'use strict';

/**
 * Shared Poseidon Merkle tree, 5D geometry, online depth-b covering solver,
 * and Circom input builders matching fw_common.circom bit-for-bit.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(__dirname, '../../issuer-hiding-recruitment/node_modules');
const { buildPoseidon } = require(path.join(DEPS, 'circomlibjs'));

const ACTION_CODE = { DUMMY: 0, DENY: 1, ALLOW: 2 };
const EMPTY_BOX10 = [1, 0, 1, 0, 1, 0, 1, 0, 0, 0];
const DUMMY_RULE = { prio: 0, action: 'DUMMY', actionCode: 0, box10: [...EMPTY_BOX10] };

let _poseidon = null;
let _F = null;

async function initPoseidon() {
  if (!_poseidon) {
    _poseidon = await buildPoseidon();
    _F = _poseidon.F;
  }
  return _poseidon;
}

function H(arr) {
  return BigInt(_F.toString(_poseidon(arr.map(BigInt))));
}

function box9to10(b9) {
  const pm = b9[8] & 3;
  return [b9[0], b9[1], b9[2], b9[3], b9[4], b9[5], b9[6], b9[7], (pm & 1) ? 1 : 0, (pm & 2) ? 1 : 0];
}

function boxIsEmpty(b) {
  return (
    b[0] > b[1] ||
    b[2] > b[3] ||
    b[4] > b[5] ||
    b[6] > b[7] ||
    (b[8] === 0 && b[9] === 0)
  );
}

function boxCanonical(b) {
  return boxIsEmpty(b) ? [...EMPTY_BOX10] : [...b];
}

function boxIntersect(a, b) {
  if (boxIsEmpty(a) || boxIsEmpty(b)) return [...EMPTY_BOX10];
  const out = [
    Math.max(a[0], b[0]),
    Math.min(a[1], b[1]),
    Math.max(a[2], b[2]),
    Math.min(a[3], b[3]),
    Math.max(a[4], b[4]),
    Math.min(a[5], b[5]),
    Math.max(a[6], b[6]),
    Math.min(a[7], b[7]),
    a[8] & b[8],
    a[9] & b[9],
  ];
  return boxIsEmpty(out) ? [...EMPTY_BOX10] : out;
}

function boxContains(outer, inner) {
  if (boxIsEmpty(inner)) return true;
  if (boxIsEmpty(outer)) return false;
  return (
    outer[0] <= inner[0] &&
    inner[1] <= outer[1] &&
    outer[2] <= inner[2] &&
    inner[3] <= outer[3] &&
    outer[4] <= inner[4] &&
    inner[5] <= outer[5] &&
    outer[6] <= inner[6] &&
    inner[7] <= outer[7] &&
    (inner[8] === 0 || outer[8] === 1) &&
    (inner[9] === 0 || outer[9] === 1)
  );
}

function boxVolume(b) {
  if (boxIsEmpty(b)) return 0n;
  const pc = BigInt(b[8] + b[9]);
  return (
    BigInt(b[1] - b[0] + 1) *
    BigInt(b[3] - b[2] + 1) *
    BigInt(b[5] - b[4] + 1) *
    BigInt(b[7] - b[6] + 1) *
    pc
  );
}

function boxWithAxis(b, ax, lo, hi) {
  const c = [...b];
  c[2 * ax] = lo;
  c[2 * ax + 1] = hi;
  return boxCanonical(c);
}

function boxWithProto(b, tcp, udp) {
  const c = [...b];
  c[8] = tcp;
  c[9] = udp;
  return boxCanonical(c);
}

function rulePrecedes(prioJ, slotJ, prioI, slotI) {
  return prioJ < prioI || (prioJ === prioI && slotJ < slotI);
}

function parseRuleObj(obj) {
  const act = obj.action;
  if (act === 'DUMMY') return { ...DUMMY_RULE, box10: [...EMPTY_BOX10] };
  return {
    prio: obj.prio,
    action: act,
    actionCode: ACTION_CODE[act],
    box10: boxCanonical(obj.box.length === 10 ? obj.box : box9to10(obj.box)),
  };
}

function ruleEquals(a, b) {
  if (a.prio !== b.prio || a.actionCode !== b.actionCode) return false;
  for (let i = 0; i < 10; i++) {
    if (a.box10[i] !== b.box10[i]) return false;
  }
  return true;
}

function boxWord0(b) {
  return (
    BigInt(b[0]) +
    (BigInt(b[1]) << 32n) +
    (BigInt(b[2]) << 64n) +
    (BigInt(b[3]) << 96n)
  );
}

function boxWord1(b) {
  return (
    BigInt(b[4]) +
    (BigInt(b[5]) << 16n) +
    (BigInt(b[6]) << 32n) +
    (BigInt(b[7]) << 48n) +
    (BigInt(b[8]) << 64n) +
    (BigInt(b[9]) << 65n)
  );
}

function ruleWord0(r) {
  return boxWord0(r.box10);
}

function ruleWord1(r) {
  return (
    boxWord1(r.box10) +
    (BigInt(r.prio) << 66n) +
    (BigInt(r.actionCode) << 98n)
  );
}

function cfgLeafHash(slot, rule, salt) {
  return H([1001n, BigInt(slot), ruleWord0(rule), ruleWord1(rule), BigInt(salt)]);
}

function auxLeafHash(slot, lockBit, salt) {
  return H([1002n, BigInt(slot), BigInt(lockBit), BigInt(salt)]);
}

function policyHash(policyBoxes10) {
  const bhs = policyBoxes10.map((b) => H([1004n, boxWord0(b), boxWord1(b)]));
  return H([1005n, ...bhs]);
}

function makeRng(seed) {
  let state = BigInt(seed) & ((1n << 64n) - 1n);
  return function nextSalt() {
    // Deterministic 128-bit splitmix64-derived salt for reproducibility
    let out = 0n;
    for (let k = 0; k < 2; k++) {
      state = (state + 0x9e3779b97f4a7c15n) & ((1n << 64n) - 1n);
      let z = state;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & ((1n << 64n) - 1n);
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & ((1n << 64n) - 1n);
      z = z ^ (z >> 31n);
      out = (out << 64n) | z;
    }
    return out;
  };
}

class PoseidonMerkleTree {
  constructor(depth, leafHashes) {
    this.depth = depth;
    this.n = 1 << depth;
    if (leafHashes.length !== this.n) throw new Error('Leaf length mismatch');
    this.levels = [leafHashes.slice()];
    let cur = this.levels[0];
    while (cur.length > 1) {
      const nxt = [];
      for (let i = 0; i < cur.length; i += 2) {
        nxt.push(H([cur[i], cur[i + 1]]));
      }
      this.levels.push(nxt);
      cur = nxt;
    }
  }

  get root() {
    return this.levels[this.depth][0];
  }

  clone() {
    return new PoseidonMerkleTree(this.depth, this.levels[0]);
  }

  getProof(idx) {
    const sibs = [];
    let pos = idx;
    for (let lvl = 0; lvl < this.depth; lvl++) {
      sibs.push(this.levels[lvl][pos ^ 1]);
      pos >>= 1;
    }
    return sibs;
  }

  updateLeaf(idx, newLeafHash) {
    this.levels[0][idx] = newLeafHash;
    let pos = idx;
    for (let lvl = 0; lvl < this.depth; lvl++) {
      const p = pos >> 1;
      this.levels[lvl + 1][p] = H([this.levels[lvl][2 * p], this.levels[lvl][2 * p + 1]]);
      pos = p;
    }
    return this.root;
  }
}

// ---------------------------------------------------------------------------
// Online depth-b covering certificate solver (lock_reuse_first)
// ---------------------------------------------------------------------------

function boundingBoxCanCover(box, cands) {
  if (cands.length === 0) return false;
  for (let ax = 0; ax < 4; ax++) {
    let mn = Infinity;
    let mx = -1;
    for (const c of cands) {
      if (c.rule.box10[2 * ax] < mn) mn = c.rule.box10[2 * ax];
      if (c.rule.box10[2 * ax + 1] > mx) mx = c.rule.box10[2 * ax + 1];
    }
    if (mn > box[2 * ax] || mx < box[2 * ax + 1]) return false;
  }
  let p8 = 0, p9 = 0;
  for (const c of cands) {
    p8 |= c.rule.box10[8];
    p9 |= c.rule.box10[9];
  }
  if ((box[8] && !p8) || (box[9] && !p9)) return false;
  return true;
}

function padEmptySubtree(depth) {
  if (depth === 0) return { leaf: true, box: [...EMPTY_BOX10], citeSlot: null };
  const ch = padEmptySubtree(depth - 1);
  return { leaf: false, box: [...EMPTY_BOX10], splitKind: 0, axis: 0, splitPoint: 0, left: ch, right: ch };
}

function padSingleSubtree(box, slot, depth) {
  if (depth === 0) return { leaf: true, box: [...box], citeSlot: slot };
  return {
    leaf: false,
    box: [...box],
    splitKind: 0, // TRIVIAL_EMPTY_RIGHT
    axis: 0,
    splitPoint: 0,
    left: padSingleSubtree(box, slot, depth - 1),
    right: padEmptySubtree(depth - 1),
  };
}

function pickSingleCover(box, cands, locks, strategy) {
  const winners = cands.filter((c) => boxContains(c.rule.box10, box));
  if (winners.length === 0) return null;
  winners.sort((a, b) => {
    if (strategy === 'lock_reuse_first') {
      const la = locks[a.slot] === 1 ? 0 : 1;
      const lb = locks[b.slot] === 1 ? 0 : 1;
      if (la !== lb) return la - lb;
    }
    const va = boxVolume(a.rule.box10);
    const vb = boxVolume(b.rule.box10);
    if (va !== vb) return va > vb ? -1 : 1;
    if (a.rule.prio !== b.rule.prio) return a.rule.prio - b.rule.prio;
    return a.slot - b.slot;
  });
  return winners[0].slot;
}

function scoreSplit(bL, bR, cands, locks, strategy) {
  let score = 0;
  let lAny = false, rAny = false, lLock = false, rLock = false, lc = 0, rc = 0;
  for (const c of cands) {
    if (boxContains(c.rule.box10, bL)) {
      lAny = true;
      if (locks[c.slot] === 1) lLock = true;
    }
    if (boxContains(c.rule.box10, bR)) {
      rAny = true;
      if (locks[c.slot] === 1) rLock = true;
    }
    if (!boxIsEmpty(boxIntersect(c.rule.box10, bL))) lc++;
    if (!boxIsEmpty(boxIntersect(c.rule.box10, bR))) rc++;
  }
  if (lAny && rAny) score += 10000;
  else if (lAny || rAny) score += 3000;
  if (strategy === 'lock_reuse_first') {
    if (lLock) score += 2000;
    if (rLock) score += 2000;
  }
  score -= (lc + rc) * 10;
  return score;
}

function searchCert(box, cands, depth, locks, strategy, budget) {
  if (boxIsEmpty(box)) return padEmptySubtree(depth);
  if (budget.visited >= budget.limit) return null;
  budget.visited++;

  const local = cands.filter((c) => !boxIsEmpty(boxIntersect(c.rule.box10, box)));
  if (local.length === 0) return null;

  const single = pickSingleCover(box, local, locks, strategy);
  if (single !== null) return padSingleSubtree(box, single, depth);
  if (depth === 0) return null;
  if (!boundingBoxCanCover(box, local)) return null;

  const splits = [];
  if (box[8] === 1 && box[9] === 1 && local.some((c) => !(c.rule.box10[8] === 1 && c.rule.box10[9] === 1))) {
    const bL = boxWithProto(box, 1, 0);
    const bR = boxWithProto(box, 0, 1);
    splits.push({ score: scoreSplit(bL, bR, local, locks, strategy), kind: 1, ax: 0, sp: 0, bL, bR });
  }
  for (let ax = 0; ax < 4; ax++) {
    const bl = box[2 * ax], bu = box[2 * ax + 1];
    if (bl >= bu) continue;
    const cuts = new Set();
    for (const c of local) {
      const cl = c.rule.box10[2 * ax], cu = c.rule.box10[2 * ax + 1];
      if (bl <= cl - 1 && cl - 1 < bu) cuts.add(cl - 1);
      if (bl <= cu && cu < bu) cuts.add(cu);
    }
    for (const s of cuts) {
      const bL = boxWithAxis(box, ax, bl, s);
      const bR = boxWithAxis(box, ax, s + 1, bu);
      splits.push({ score: scoreSplit(bL, bR, local, locks, strategy), kind: 2, ax, sp: s, bL, bR });
    }
  }
  splits.sort((a, b) => b.score - a.score);

  for (const sp of splits) {
    if (budget.visited >= budget.limit) return null;
    const leftSub = searchCert(sp.bL, local, depth - 1, locks, strategy, budget);
    if (!leftSub) continue;
    const rightSub = searchCert(sp.bR, local, depth - 1, locks, strategy, budget);
    if (!rightSub) continue;
    return {
      leaf: false,
      box: [...box],
      splitKind: sp.kind,
      axis: sp.ax,
      splitPoint: sp.sp,
      left: leftSub,
      right: rightSub,
    };
  }
  return null;
}

function solveCoverCert(riskBox, allowSlot, allowPrio, rules, locks, b, strategy = 'lock_reuse_first', nodeBudget = 2000) {
  if (boxIsEmpty(riskBox)) return { ok: true, tree: padEmptySubtree(b), cited: [] };
  const allCands = [];
  for (let slot = 0; slot < rules.length; slot++) {
    const r = rules[slot];
    if (r.actionCode === 1 && rulePrecedes(r.prio, slot, allowPrio, allowSlot) && !boxIsEmpty(boxIntersect(r.box10, riskBox))) {
      allCands.push({ slot, rule: r });
    }
  }
  if (allCands.length === 0) return { ok: false, tree: null, cited: [] };

  let tree = null;
  if (strategy === 'lock_reuse_first') {
    const lockedCands = allCands.filter((c) => locks[c.slot] === 1);
    if (lockedCands.length > 0) {
      tree = searchCert(riskBox, lockedCands, b, locks, strategy, { visited: 0, limit: Math.max(200, Math.floor(nodeBudget / 3)) });
    }
  }
  if (!tree) {
    tree = searchCert(riskBox, allCands, b, locks, strategy, { visited: 0, limit: nodeBudget });
  }
  if (!tree) return { ok: false, tree: null, cited: [] };

  const cited = [];
  (function collect(node) {
    if (node.leaf) {
      if (node.citeSlot !== null) cited.push(node.citeSlot);
    } else {
      collect(node.left);
      collect(node.right);
    }
  })(tree);

  return { ok: true, tree, cited: [...new Set(cited)].sort((a, z) => a - z) };
}

function flattenCertToWitness(tree, b, d, rules, cfgSalts, cfgTree, auxSalts, auxTree) {
  const numInternal = (1 << b) - 1;
  const numLeaves = 1 << b;
  const totalBoxes = (1 << (b + 1)) - 1;

  const tree_boxes = Array.from({ length: totalBoxes }, () => [...EMPTY_BOX10]);
  const split_kind = Array(numInternal).fill(0);
  const split_axis = Array(numInternal).fill(0);
  const split_point = Array(numInternal).fill(0);

  const cite_slot = Array(numLeaves).fill(0);
  const deny_prio = Array(numLeaves).fill(0);
  const deny_action = Array(numLeaves).fill(0);
  const deny_box = Array.from({ length: numLeaves }, () => [...EMPTY_BOX10]);
  const deny_cfg_salt = Array(numLeaves).fill('0');
  const deny_cfg_sibs = Array.from({ length: numLeaves }, () => Array(d).fill('0'));
  const deny_aux_salt = Array(numLeaves).fill('0');
  const deny_aux_sibs = Array.from({ length: numLeaves }, () => Array(d).fill('0'));

  const useTree = tree || padEmptySubtree(b);

  function walk(node, heapIdx) {
    tree_boxes[heapIdx] = node.box.map((x) => x.toString());
    if (node.leaf) {
      const lIdx = heapIdx - numInternal;
      if (node.citeSlot !== null) {
        const j = node.citeSlot;
        cite_slot[lIdx] = j.toString();
        deny_prio[lIdx] = rules[j].prio.toString();
        deny_action[lIdx] = rules[j].actionCode.toString();
        deny_box[lIdx] = rules[j].box10.map((x) => x.toString());
        deny_cfg_salt[lIdx] = cfgSalts[j].toString();
        if (cfgTree) deny_cfg_sibs[lIdx] = cfgTree.getProof(j).map(String);
        if (auxTree) {
          deny_aux_salt[lIdx] = auxSalts[j].toString();
          deny_aux_sibs[lIdx] = auxTree.getProof(j).map(String);
        }
      } else {
        deny_box[lIdx] = EMPTY_BOX10.map((x) => x.toString());
      }
    } else {
      split_kind[heapIdx] = node.splitKind.toString();
      split_axis[heapIdx] = node.axis.toString();
      split_point[heapIdx] = node.splitPoint.toString();
      walk(node.left, 2 * heapIdx + 1);
      walk(node.right, 2 * heapIdx + 2);
    }
  }
  walk(useTree, 0);

  return {
    tree_boxes,
    split_kind,
    split_axis,
    split_point,
    cite_slot,
    deny_prio,
    deny_action,
    deny_box,
    deny_cfg_salt,
    deny_cfg_sibs,
    deny_aux_salt,
    deny_aux_sibs,
  };
}

function buildStateFromRules(d, rules, rng, prevCfgTree = null, prevCfgSalts = null, prevRules = null) {
  const n = 1 << d;
  const salts = [];
  if (!prevCfgTree) {
    for (let i = 0; i < n; i++) salts.push(rng());
    const leaves = rules.map((r, i) => cfgLeafHash(i, r, salts[i]));
    return { cfgTree: new PoseidonMerkleTree(d, leaves), cfgSalts: salts };
  }
  const tree = prevCfgTree.clone();
  for (let i = 0; i < n; i++) {
    if (!ruleEquals(prevRules[i], rules[i])) {
      const s = rng();
      salts.push(s);
      tree.updateLeaf(i, cfgLeafHash(i, rules[i], s));
    } else {
      salts.push(prevCfgSalts[i]);
    }
  }
  return { cfgTree: tree, cfgSalts: salts };
}

function buildAuxTree(d, locks, rng) {
  const n = 1 << d;
  const auxSalts = Array.from({ length: n }, () => rng());
  const leaves = locks.map((p, i) => auxLeafHash(i, p, auxSalts[i]));
  return { auxTree: new PoseidonMerkleTree(d, leaves), auxSalts };
}

// Witness serialization is independent of the routing predicate.
function buildEditWitness({
  d, kMax, changed, prevRules, prevCfgTree, prevCfgSalts, prevLocks, prevAuxTree, prevAuxSalts,
  newRules, newCfgTree, newCfgSalts,
}) {
  const edit_active = Array(kMax).fill('0');
  const edit_slot = Array(kMax).fill('0');
  const old_prio = Array(kMax).fill('0');
  const old_action = Array(kMax).fill('0');
  const old_box = Array.from({ length: kMax }, () => EMPTY_BOX10.map(String));
  const old_cfg_salt = Array(kMax).fill('0');
  const new_prio = Array(kMax).fill('0');
  const new_action = Array(kMax).fill('0');
  const new_box = Array.from({ length: kMax }, () => EMPTY_BOX10.map(String));
  const new_cfg_salt = Array(kMax).fill('0');
  const cfg_sibs = Array.from({ length: kMax }, () => Array(d).fill('0'));
  const old_lock = Array(kMax).fill('0');
  const old_aux_salt = Array(kMax).fill('0');
  const old_aux_sibs = Array.from({ length: kMax }, () => Array(d).fill('0'));

  if (changed.length > kMax) throw new Error('Too many edits for the witness layout');
  const workCfg = prevCfgTree.clone();
  for (let u = 0; u < changed.length; u++) {
    const idx = changed[u];
    const oldR = prevRules[idx];
    const newR = newRules[idx];
    const op = prevLocks[idx];
    edit_active[u] = '1';
    edit_slot[u] = idx.toString();
    old_prio[u] = oldR.prio.toString();
    old_action[u] = oldR.actionCode.toString();
    old_box[u] = oldR.box10.map(String);
    old_cfg_salt[u] = prevCfgSalts[idx].toString();
    new_prio[u] = newR.prio.toString();
    new_action[u] = newR.actionCode.toString();
    new_box[u] = newR.box10.map(String);
    new_cfg_salt[u] = newCfgSalts[idx].toString();
    cfg_sibs[u] = workCfg.getProof(idx).map(String);
    workCfg.updateLeaf(idx, cfgLeafHash(idx, newR, newCfgSalts[idx]));

    old_lock[u] = op.toString();
    old_aux_salt[u] = prevAuxSalts[idx].toString();
    old_aux_sibs[u] = prevAuxTree.getProof(idx).map(String);
  }

  if (workCfg.root !== newCfgTree.root) throw new Error('Internal cfg root mismatch');
  return { edit_active, edit_slot, old_prio, old_action, old_box, old_cfg_salt, cfg_sibs,
    new_prio, new_action, new_box, new_cfg_salt, old_lock, old_aux_salt, old_aux_sibs };
}

function changedSlots(prevRules, newRules) {
  if (prevRules.length !== newRules.length) throw new Error('Rule capacity changed');
  return newRules.flatMap((rule, index) => ruleEquals(prevRules[index], rule) ? [] : [index]);
}

function lockedDenyFailure(oldRule, newRule, lock) {
  if (lock !== 1) return null;
  if (oldRule.actionCode !== 1 || newRule.actionCode !== 1) return 'LOCKED_DENY_ACTION';
  if (newRule.prio > oldRule.prio) return 'LOCKED_DENY_DEMOTE';
  if (!boxContains(newRule.box10, oldRule.box10)) return 'LOCKED_DENY_NARROW';
  return null;
}

function buildLightCircuitInput(args) {
  const {
    kMax, scopeId, prevVer, newVer, policyBoxes10, prevRules, newRules,
    prevLocks, prevCfgTree, prevAuxTree, newCfgTree, allowInheritance = false,
  } = args;
  const changed = changedSlots(prevRules, newRules);
  if (changed.length > kMax) return { ok: false, reason: 'BATCH_EXCEEDS_K_MAX' };

  for (const idx of changed) {
    const oldRule = prevRules[idx];
    const newRule = newRules[idx];
    const failure = lockedDenyFailure(oldRule, newRule, prevLocks[idx]);
    if (failure) return { ok: false, reason: failure };
    if (newRule.actionCode !== 2) continue;
    const inherited = allowInheritance && oldRule.actionCode === 2 &&
      oldRule.prio <= newRule.prio && boxContains(oldRule.box10, newRule.box10);
    if (!inherited && policyBoxes10.some(box => !boxIsEmpty(boxIntersect(box, newRule.box10)))) {
      return { ok: false, reason: 'REQUIRES_CERT_RISKY_ALLOW' };
    }
  }

  return {
    ok: true,
    reason: 'OK',
    changedCount: changed.length,
    input: {
      scope_id: scopeId.toString(),
      prev_ver: prevVer.toString(),
      new_ver: newVer.toString(),
      prev_cfg_root: prevCfgTree.root.toString(),
      prev_aux_root: prevAuxTree.root.toString(),
      new_cfg_root: newCfgTree.root.toString(),
      policy_hash: policyHash(policyBoxes10).toString(),
      policy_boxes: policyBoxes10.map(box => box.map(String)),
      ...buildEditWitness({ ...args, changed }),
    },
  };
}

function buildCertCircuitInput(args) {
  const {
    d, Q, kMax, b, maxAuxUpds, scopeId, prevVer, newVer, policyBoxes10,
    prevRules, prevCfgTree, prevLocks, prevAuxTree, prevAuxSalts,
    newRules, newCfgTree, newCfgSalts, rng, strategy = 'lock_reuse_first',
  } = args;
  const changed = changedSlots(prevRules, newRules);
  if (changed.length > kMax) return { ok: false, reason: 'BATCH_EXCEEDS_K_MAX' };
  for (const idx of changed) {
    const failure = lockedDenyFailure(prevRules[idx], newRules[idx], prevLocks[idx]);
    if (failure) return { ok: false, reason: failure };
  }
  const editWitness = buildEditWitness({ ...args, changed });

  // Solve covering certificates on FINAL rules
  const newLocks = prevLocks.slice();
  const newlyLocked = [];
  const solvedTrees = Array.from({ length: kMax }, () => Array(Q).fill(null));
  let multiDenyCount = 0;

  for (let u = 0; u < changed.length; u++) {
    const idx = changed[u];
    const newR = newRules[idx];
    if (newR.actionCode !== 2) continue;
    for (let q = 0; q < Q; q++) {
      const risk = boxIntersect(policyBoxes10[q], newR.box10);
      if (boxIsEmpty(risk)) continue;
      const res = solveCoverCert(risk, idx, newR.prio, newRules, newLocks, b, strategy);
      if (!res.ok) return { ok: false, reason: 'NO_CERT_AT_DEPTH_B' };
      solvedTrees[u][q] = res.tree;
      if (res.cited.length > 1) multiDenyCount++;
      for (const j of res.cited) {
        if (newLocks[j] === 0) {
          newLocks[j] = 1;
          newlyLocked.push(j);
        }
      }
    }
  }

  if (newlyLocked.length > maxAuxUpds) return { ok: false, reason: 'EXCEEDS_MAX_AUX_UPDS' };

  // Build atomic monotonic aux updates prevAuxTree -> newAuxTree
  const workAux = prevAuxTree.clone();
  const newAuxSalts = prevAuxSalts.slice();
  const aux_upd_active = Array(maxAuxUpds).fill('0');
  const aux_upd_slot = Array(maxAuxUpds).fill('0');
  const aux_upd_old_lock = Array(maxAuxUpds).fill('0');
  const aux_upd_old_salt = Array(maxAuxUpds).fill('0');
  const aux_upd_new_salt = Array(maxAuxUpds).fill('0');
  const aux_upd_sibs = Array.from({ length: maxAuxUpds }, () => Array(d).fill('0'));

  for (let m = 0; m < newlyLocked.length; m++) {
    const j = newlyLocked[m];
    const ns = rng();
    aux_upd_active[m] = '1';
    aux_upd_slot[m] = j.toString();
    aux_upd_old_lock[m] = prevLocks[j].toString();
    aux_upd_old_salt[m] = newAuxSalts[j].toString();
    aux_upd_new_salt[m] = ns.toString();
    aux_upd_sibs[m] = workAux.getProof(j).map(String);
    newAuxSalts[j] = ns;
    workAux.updateLeaf(j, auxLeafHash(j, 1, ns));
  }

  // Flatten all kMax * Q certificates against FINAL roots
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
  const cert_deny_aux_salt = [];
  const cert_deny_aux_sibs = [];

  for (let u = 0; u < kMax; u++) {
    cert_tree_boxes.push([]); cert_split_kind.push([]); cert_split_axis.push([]); cert_split_point.push([]);
    cert_cite_slot.push([]); cert_deny_prio.push([]); cert_deny_action.push([]); cert_deny_box.push([]);
    cert_deny_cfg_salt.push([]); cert_deny_cfg_sibs.push([]); cert_deny_aux_salt.push([]); cert_deny_aux_sibs.push([]);
    for (let q = 0; q < Q; q++) {
      const f = flattenCertToWitness(
        solvedTrees[u][q], b, d, newRules, newCfgSalts, newCfgTree, newAuxSalts, workAux
      );
      cert_tree_boxes[u].push(f.tree_boxes);
      cert_split_kind[u].push(f.split_kind);
      cert_split_axis[u].push(f.split_axis);
      cert_split_point[u].push(f.split_point);
      cert_cite_slot[u].push(f.cite_slot);
      cert_deny_prio[u].push(f.deny_prio);
      cert_deny_action[u].push(f.deny_action);
      cert_deny_box[u].push(f.deny_box);
      cert_deny_cfg_salt[u].push(f.deny_cfg_salt);
      cert_deny_cfg_sibs[u].push(f.deny_cfg_sibs);
      cert_deny_aux_salt[u].push(f.deny_aux_salt);
      cert_deny_aux_sibs[u].push(f.deny_aux_sibs);
    }
  }

  return {
    ok: true,
    reason: 'OK',
    changedCount: changed.length,
    newlyLockedCount: newlyLocked.length,
    multiDenyCount,
    newAuxTree: workAux,
    newAuxSalts,
    newLocks,
    input: {
      scope_id: scopeId.toString(),
      prev_ver: prevVer.toString(),
      new_ver: newVer.toString(),
      prev_cfg_root: prevCfgTree.root.toString(),
      prev_aux_root: prevAuxTree.root.toString(),
      new_cfg_root: newCfgTree.root.toString(),
      new_aux_root: workAux.root.toString(),
      policy_hash: policyHash(policyBoxes10).toString(),
      policy_boxes: policyBoxes10.map((bx) => bx.map(String)),
      ...editWitness,
      aux_upd_active, aux_upd_slot, aux_upd_old_lock, aux_upd_old_salt, aux_upd_new_salt, aux_upd_sibs,
      cert_tree_boxes, cert_split_kind, cert_split_axis, cert_split_point,
      cert_cite_slot, cert_deny_prio, cert_deny_action, cert_deny_box,
      cert_deny_cfg_salt, cert_deny_cfg_sibs, cert_deny_aux_salt, cert_deny_aux_sibs,
    },
  };
}

function buildFullCircuitInput({
  d, Q, b, K_cov, scopeId, ver, policyBoxes10,
  rules, cfgTree, cfgSalts, rng, backend = 'merkle',
  strategy = backend === 'pure_lookup' ? 'greedy_first' : 'lock_reuse_first',
}) {
  const n = 1 << d;
  const merkle = backend === 'merkle';
  const checkpoint = backend === 'ckpt_lookup';
  if (!merkle && !checkpoint && backend !== 'pure_lookup') throw new Error('Unknown full backend');
  const locks = Array(n).fill(0);
  const poolItems = [];

  for (let i = 0; i < n; i++) {
    const r = rules[i];
    if (r.actionCode !== 2) continue;
    for (let q = 0; q < Q; q++) {
      const risk = boxIntersect(policyBoxes10[q], r.box10);
      if (boxIsEmpty(risk)) continue;
      if (poolItems.length >= K_cov) return { ok: false, reason: 'K_COV_EXCEEDED' };
      const res = solveCoverCert(risk, i, r.prio, rules, locks, b, strategy);
      if (!res.ok) return { ok: false, reason: 'NO_CERT_AT_DEPTH_B' };
      if (merkle || checkpoint) {
        for (const j of res.cited) locks[j] = 1;
      }
      poolItems.push({ slot: i, q, prio: r.prio, risk, tree: res.tree });
    }
  }

  const { auxTree, auxSalts } = merkle || checkpoint ? buildAuxTree(d, locks, rng) : {};

  const pool_slot = Array(K_cov).fill('0');
  const pool_q = Array(K_cov).fill('0');
  const pool_prio = Array(K_cov).fill('0');
  const pool_box = Array.from({ length: K_cov }, () => EMPTY_BOX10.map(String));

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
  const cert_deny_aux_salt = [];
  const cert_deny_aux_sibs = [];

  for (let s = 0; s < K_cov; s++) {
    let t = null;
    if (s < poolItems.length) {
      const it = poolItems[s];
      pool_slot[s] = it.slot.toString();
      pool_q[s] = it.q.toString();
      pool_prio[s] = it.prio.toString();
      pool_box[s] = it.risk.map(String);
      t = it.tree;
    }
    const f = flattenCertToWitness(t, b, d, rules, cfgSalts, merkle ? cfgTree : null, auxSalts, merkle ? auxTree : null);
    cert_tree_boxes.push(f.tree_boxes);
    cert_split_kind.push(f.split_kind);
    cert_split_axis.push(f.split_axis);
    cert_split_point.push(f.split_point);
    cert_cite_slot.push(f.cite_slot);
    cert_deny_prio.push(f.deny_prio);
    cert_deny_action.push(f.deny_action);
    cert_deny_box.push(f.deny_box);
    cert_deny_cfg_salt.push(f.deny_cfg_salt);
    cert_deny_cfg_sibs.push(f.deny_cfg_sibs);
    cert_deny_aux_salt.push(f.deny_aux_salt);
    cert_deny_aux_sibs.push(f.deny_aux_sibs);
  }

  return {
    ok: true,
    reason: 'OK',
    riskyCount: poolItems.length,
    auxTree,
    auxSalts,
    locks,
    input: {
      scope_id: scopeId.toString(),
      ver: ver.toString(),
      cfg_root: cfgTree.root.toString(),
      ...(merkle || checkpoint ? {
        aux_root: merkle ? auxTree.root.toString() : [auxTree.root.toString()],
        aux_locks: locks.map(String),
        aux_salts: auxSalts.map(String),
      } : {}),
      policy_hash: policyHash(policyBoxes10).toString(),
      policy_boxes: policyBoxes10.map((bx) => bx.map(String)),
      rules_prio: rules.map((r) => r.prio.toString()),
      rules_action: rules.map((r) => r.actionCode.toString()),
      rules_box: rules.map((r) => r.box10.map(String)),
      rules_cfg_salt: cfgSalts.map(String),
      pool_slot, pool_q, pool_prio, pool_box,
      cert_tree_boxes, cert_split_kind, cert_split_axis, cert_split_point,
      cert_cite_slot, cert_deny_prio, cert_deny_action, cert_deny_box,
      cert_deny_cfg_salt,
      ...(merkle ? { cert_deny_cfg_sibs, cert_deny_aux_salt, cert_deny_aux_sibs } : {}),
    },
  };
}

module.exports = {
  ACTION_CODE,
  EMPTY_BOX10,
  DUMMY_RULE,
  initPoseidon,
  H,
  box9to10,
  boxIsEmpty,
  boxIntersect,
  boxContains,
  parseRuleObj,
  ruleEquals,
  cfgLeafHash,
  auxLeafHash,
  policyHash,
  makeRng,
  PoseidonMerkleTree,
  buildStateFromRules,
  buildAuxTree,
  changedSlots,
  buildEditWitness,
  solveCoverCert,
  buildLightCircuitInput,
  buildCertCircuitInput,
  buildFullCircuitInput,
};
