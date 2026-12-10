'use strict';
const assert = require('node:assert/strict');
require('../project_dependencies.cjs');
const E = require('../fw_zk_engine.cjs');
const F = require('../fw_freeze_engine.cjs');

// Produce the same sequential edit witnesses as Freeze, without an auxiliary tree.
function buildInput(args, slots, citations) {
  const {d,Q,kMax,scopeId,prevVer,newVer,prevRules,newRules,policyBoxes10,
    prevCfgTree,prevCfgSalts,newCfgTree,newCfgSalts} = args;
  const input = {
    scope_id:String(scopeId), prev_ver:String(prevVer), new_ver:String(newVer),
    prev_cfg_root:String(prevCfgTree.root), new_cfg_root:String(newCfgTree.root),
    policy_hash:String(E.policyHash(policyBoxes10)), policy_boxes:policyBoxes10.map(b=>b.map(String)),
  };
  for (const field of ['edit_active','edit_slot','old_prio','old_action','old_box','old_cfg_salt',
    'new_prio','new_action','new_box','new_cfg_salt','cfg_sibs','cite_slot','cite_prio','cite_action',
    'cite_box','cite_salt','cite_sibs']) input[field]=[];
  const tree = prevCfgTree.clone();
  for (let u=0; u<kMax; u++) {
    const active = u < slots.length;
    const slot = active ? slots[u] : 0;
    input.edit_active.push(active?'1':'0');
    input.edit_slot.push(String(slot));
    for (const [prefix,rules,salts] of [['old',prevRules,prevCfgSalts],['new',newRules,newCfgSalts]]) {
      const rule = active ? rules[slot] : E.DUMMY_RULE;
      input[prefix+'_prio'].push(String(rule.prio));
      input[prefix+'_action'].push(String(rule.actionCode));
      input[prefix+'_box'].push(rule.box10.map(String));
      input[prefix+'_cfg_salt'].push(active?String(salts[slot]):'0');
    }
    input.cfg_sibs.push(active?tree.getProof(slot).map(String):Array(d).fill('0'));
    if (active) tree.updateLeaf(slot,E.cfgLeafHash(slot,newRules[slot],newCfgSalts[slot]));
    const leaves = Array.from({length:Q},(_,q)=>{
      const j = citations[u]?.[q];
      const r = j == null ? E.DUMMY_RULE : newRules[j];
      return {slot:String(j??0),prio:String(r.prio),action:String(r.actionCode),box:r.box10.map(String),
        salt:j==null?'0':String(newCfgSalts[j]),sibs:j==null?Array(d).fill('0'):newCfgTree.getProof(j).map(String)};
    });
    for (const field of Object.keys(leaves[0])) input['cite_'+field].push(leaves.map(l=>l[field]));
  }
  assert.equal(tree.root,newCfgTree.root,'sequential edit root');
  return input;
}

function replace(args) {
  const {prevRules,newRules,policyBoxes10,kMax}=args;
  const changed=E.changedSlots(prevRules,newRules);
  if(changed.length>kMax) return {ok:false,reason:'CAPACITY'};
  const citations=[];
  let examined=0;
  for(const i of changed) {
    const a=prevRules[i], b=newRules[i];
    const row=[];
    citations.push(row);
    if(b.actionCode===2 && F.boxHitsPolicy(b.box10,policyBoxes10) &&
       !(a.actionCode===2 && a.prio<=b.prio && E.boxContains(a.box10,b.box10)))
      return {ok:false,reason:'ALLOW_REQUIRES_CERT',examined};
    if(a.actionCode!==1 || (b.actionCode===1 && b.prio<=a.prio && E.boxContains(b.box10,a.box10))) continue;
    for(let q=0;q<policyBoxes10.length;q++) {
      const y=E.boxIntersect(a.box10,policyBoxes10[q]);
      if(E.boxIsEmpty(y)) continue;
      const j=newRules.findIndex((r,j)=>{
        examined++;
        return i!==j && r.actionCode===1 && (r.prio<a.prio || (r.prio===a.prio && j<i)) && E.boxContains(r.box10,y);
      });
      if(j<0) return {ok:false,reason:'NO_EARLIER_SINGLE_LEAF',examined};
      row[q]=j;
    }
  }
  return {ok:true,input:buildInput(args,changed,citations),citations,examined};
}
module.exports={replace,buildInput};
