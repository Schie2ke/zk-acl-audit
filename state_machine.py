"""Dual-tree stateful incremental auditing protocol: ControlPlane, Prover, and Verifier
(Spec v2.1 §3–§4, Checkpoint 2).

Implements:
- Policy-agnostic salted control-plane snapshot signing (R_cfg)
- Separate proof-maintained auxiliary lock tree (R_aux)
- Direct risk-instance binding in ProveFull / VerifyFull (no unverified Fiat-Shamir)
- Atomic two-phase ProveDelta / VerifyDelta (Phase A config updates + monotonic lock check;
  Phase B atomic lock updates + final-state covering certificate verification)
- Separate tracking of current_safe and contiguous_since (STRICT_CONTIGUOUS vs GAP_TOLERANT)
- Explicit LeakageRecord logging matching L(t)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import random
import struct
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

from certificate import (
    CoverCert,
    StrategyType,
    find_cover_cert,
    verify_cover_cert,
)
from models import (
    CircuitTier,
    DUMMY_RULE,
    LeakageRecord,
    Policy,
    Rule,
    SaltedMerkleTree,
    SignedSnapshot,
    TAG_AUX_LEAF,
    TAG_CFG_LEAF,
    TAG_SNAP,
    VerifierState,
    serialize_lock_bit,
)


def _rand_salt(rng: random.Random) -> bytes:
    return rng.getrandbits(128).to_bytes(16, "big")


class ControlPlane:
    """Trusted per-scope snapshot exporter and policy-agnostic signer."""

    def __init__(self, secret_key: bytes, rng_seed: int = 1337) -> None:
        self._key = secret_key
        self._rng = random.Random(rng_seed)

    def _sign_payload(
        self,
        scope_id: str,
        ver: int,
        ts: int,
        R_cfg: bytes,
        N_tier: int,
    ) -> bytes:
        msg = (
            TAG_SNAP
            + scope_id.encode("utf-8")
            + b"\x00"
            + struct.pack(">QQI", ver, ts, N_tier)
            + R_cfg
        )
        return hmac.new(self._key, msg, hashlib.sha256).digest()

    def verify_signature(self, snap: SignedSnapshot) -> bool:
        expected = self._sign_payload(snap.scope_id, snap.ver, snap.ts, snap.R_cfg, snap.N_tier)
        return hmac.compare_digest(expected, snap.sig)

    def commit_snapshot(
        self,
        scope_id: str,
        ver: int,
        ts: int,
        rules: Sequence[Rule],
        prev_cfg_tree: Optional[SaltedMerkleTree] = None,
    ) -> Tuple[SaltedMerkleTree, SignedSnapshot]:
        n = len(rules)
        payloads = [r.serialize() for r in rules]
        if prev_cfg_tree is None:
            salts = [_rand_salt(self._rng) for _ in range(n)]
            tree = SaltedMerkleTree(TAG_CFG_LEAF, payloads, salts)
        else:
            if prev_cfg_tree.n != n:
                raise ValueError("N_tier mismatch with previous config tree")
            tree = prev_cfg_tree.clone()
            for i in range(n):
                if payloads[i] != tree.payloads[i]:
                    tree.update_leaf(i, payloads[i], _rand_salt(self._rng))
        sig = self._sign_payload(scope_id, ver, ts, tree.root, n)
        snap = SignedSnapshot(scope_id=scope_id, ver=ver, ts=ts, R_cfg=tree.root, N_tier=n, sig=sig)
        return (tree, snap)


@dataclass
class FullProof:
    snapshot: SignedSnapshot
    aux_root: bytes
    tier: CircuitTier
    rules: List[Rule]
    cfg_salts: List[bytes]
    aux_locks: List[int]
    aux_salts: List[bytes]
    # (allow_slot, q) -> (CoverCert, cfg_openings, aux_openings)
    risk_certs: Dict[
        Tuple[int, int],
        Tuple[
            CoverCert,
            Dict[int, Tuple[Rule, bytes, Tuple[bytes, ...]]],
            Dict[int, Tuple[int, bytes, Tuple[bytes, ...]]],
        ],
    ]
    prover_stats: Dict[str, int] = field(default_factory=dict)


@dataclass
class DeltaSlotEdit:
    slot: int
    old_rule: Rule
    old_cfg_salt: bytes
    new_rule: Rule
    new_cfg_salt: bytes
    cfg_siblings: Tuple[bytes, ...]
    old_lock: int
    old_aux_salt: bytes
    old_aux_siblings: Tuple[bytes, ...]


@dataclass
class DeltaAuxUpdate:
    slot: int
    old_lock: int
    old_aux_salt: bytes
    new_lock: int
    new_aux_salt: bytes
    aux_siblings: Tuple[bytes, ...]


@dataclass
class DeltaProof:
    snapshot: SignedSnapshot
    prev_cfg_root: bytes
    prev_aux_root: bytes
    new_aux_root: bytes
    tier: CircuitTier
    slot_edits: List[DeltaSlotEdit]
    aux_updates: List[DeltaAuxUpdate]
    risk_certs: Dict[
        Tuple[int, int],
        Tuple[
            CoverCert,
            Dict[int, Tuple[Rule, bytes, Tuple[bytes, ...]]],
            Dict[int, Tuple[int, bytes, Tuple[bytes, ...]]],
        ],
    ]
    prover_stats: Dict[str, int] = field(default_factory=dict)


@dataclass
class DeltaLightProof:
    """Light incremental proof (Spec v2.1 / Checkpoint 3):
    Enforces Condition A (Eq. 2 monotonic preservation with verified old_lock proofs),
    Condition B (all edited slots whose final action is ALLOW have empty F_q intersection),
    and Condition C (R_aux_new == R_aux_old, zero covering cert slots).
    """
    snapshot: SignedSnapshot
    prev_cfg_root: bytes
    prev_aux_root: bytes
    tier: CircuitTier
    slot_edits: List[DeltaSlotEdit]
    prover_stats: Dict[str, int] = field(default_factory=dict)


class AuditProver:
    """Honest prover implementing ProveFull and ProveDelta with selectable online strategy."""

    def __init__(self, rng_seed: int = 2026) -> None:
        self._rng = random.Random(rng_seed)

    def prove_full(
        self,
        rules: Sequence[Rule],
        cfg_tree: SaltedMerkleTree,
        snapshot: SignedSnapshot,
        policy: Policy,
        tier: CircuitTier,
        strategy: StrategyType = "lock_reuse_first",
        node_budget: int = 2000,
    ) -> Tuple[str, Optional[FullProof], Optional[SaltedMerkleTree], Optional[List[int]], Dict[str, int]]:
        """Generate a FULL baseline proof (also resets/compacts stale locks)."""
        n = len(rules)
        locks = [0] * n
        certs_raw: Dict[Tuple[int, int], CoverCert] = {}
        stats: Dict[str, int] = {
            "risky_instances": 0,
            "solver_nodes": 0,
            "multi_deny_certs": 0,
            "max_eff_depth": 0,
            "new_locks_set": 0,
        }

        for i, r in enumerate(rules):
            if r.action != "ALLOW" or r.box.is_empty():
                continue
            for q, fq in enumerate(policy.forbidden_boxes):
                risk = fq.intersect(r.box)
                if risk.is_empty():
                    continue
                stats["risky_instances"] += 1
                if stats["risky_instances"] > tier.K_cov:
                    return ("K_COV_EXCEEDED", None, None, None, stats)

                status, cert, sstats = find_cover_cert(
                    risk_box=risk,
                    allow_slot=i,
                    allow_prio=r.prio,
                    rules=rules,
                    current_locks=locks,
                    b=tier.b,
                    strategy=strategy,
                    node_budget=node_budget,
                )
                stats["solver_nodes"] += sstats.nodes_visited
                if status != "CERTIFIED" or cert is None:
                    return (status, None, None, None, stats)

                certs_raw[(i, q)] = cert
                cited = cert.cited_slots()
                if len(cited) > 1:
                    stats["multi_deny_certs"] += 1
                if sstats.effective_depth > stats["max_eff_depth"]:
                    stats["max_eff_depth"] = sstats.effective_depth
                for j in cited:
                    if locks[j] == 0:
                        locks[j] = 1
                        stats["new_locks_set"] += 1

        aux_payloads = [serialize_lock_bit(p) for p in locks]
        aux_salts = [_rand_salt(self._rng) for _ in range(n)]
        aux_tree = SaltedMerkleTree(TAG_AUX_LEAF, aux_payloads, aux_salts)

        risk_certs: FullProof.__annotations__["risk_certs"] = {}
        for key, cert in certs_raw.items():
            cited = cert.cited_slots()
            cfg_openings = {
                j: (rules[j], cfg_tree.salts[j], cfg_tree.get_proof(j))
                for j in cited
            }
            aux_openings = {
                j: (locks[j], aux_tree.salts[j], aux_tree.get_proof(j))
                for j in cited
            }
            risk_certs[key] = (cert, cfg_openings, aux_openings)

        proof = FullProof(
            snapshot=snapshot,
            aux_root=aux_tree.root,
            tier=tier,
            rules=list(rules),
            cfg_salts=list(cfg_tree.salts),
            aux_locks=list(locks),
            aux_salts=aux_salts,
            risk_certs=risk_certs,
            prover_stats=stats,
        )
        return ("CERTIFIED", proof, aux_tree, locks, stats)

    def prove_delta(
        self,
        prev_rules: Sequence[Rule],
        prev_cfg_tree: SaltedMerkleTree,
        prev_locks: Sequence[int],
        prev_aux_tree: SaltedMerkleTree,
        new_rules: Sequence[Rule],
        new_cfg_tree: SaltedMerkleTree,
        new_snapshot: SignedSnapshot,
        policy: Policy,
        tier: CircuitTier,
        strategy: StrategyType = "lock_reuse_first",
        node_budget: int = 2000,
    ) -> Tuple[str, Optional[DeltaProof], Optional[SaltedMerkleTree], Optional[List[int]], Dict[str, int]]:
        """Generate a two-phase incremental DELTA proof if fast-path conditions hold."""
        n = len(new_rules)
        changed_slots = [i for i in range(n) if prev_rules[i].serialize() != new_rules[i].serialize()]
        stats: Dict[str, int] = {
            "changed_slots": len(changed_slots),
            "risky_instances_checked": 0,
            "solver_nodes": 0,
            "new_locks_added": 0,
            "multi_deny_certs": 0,
            "max_eff_depth": 0,
        }

        if len(changed_slots) > tier.k_max:
            return ("BATCH_EXCEEDS_K_MAX", None, None, None, stats)

        # Phase A: verify Eq. (2) monotonic preservation on all edited slots & build sequential cfg proofs
        working_cfg = prev_cfg_tree.clone()
        slot_edits: List[DeltaSlotEdit] = []
        for idx in changed_slots:
            old_r = prev_rules[idx]
            new_r = new_rules[idx]
            old_p = prev_locks[idx]

            if old_p == 1:
                if old_r.action != "DENY" or new_r.action != "DENY":
                    if new_r.action == "DUMMY":
                        return ("FALLBACK_DELETE_LOCKED_DENY", None, None, None, stats)
                    return ("FALLBACK_RETYPE_LOCKED_DENY", None, None, None, stats)
                if new_r.prio > old_r.prio:
                    return ("FALLBACK_DEMOTE_LOCKED_DENY", None, None, None, stats)
                if not new_r.box.contains(old_r.box):
                    return ("FALLBACK_NARROW_LOCKED_DENY", None, None, None, stats)

            cfg_sibs = working_cfg.get_proof(idx)
            old_cfg_salt = working_cfg.salts[idx]
            new_cfg_salt = new_cfg_tree.salts[idx]
            working_cfg.update_leaf(idx, new_r.serialize(), new_cfg_salt)

            slot_edits.append(
                DeltaSlotEdit(
                    slot=idx,
                    old_rule=old_r,
                    old_cfg_salt=old_cfg_salt,
                    new_rule=new_r,
                    new_cfg_salt=new_cfg_salt,
                    cfg_siblings=cfg_sibs,
                    old_lock=old_p,
                    old_aux_salt=prev_aux_tree.salts[idx],
                    old_aux_siblings=prev_aux_tree.get_proof(idx),
                )
            )

        assert working_cfg.root == new_cfg_tree.root == new_snapshot.R_cfg

        # Phase B: solve covering certificates for edited slots whose final action is ALLOW
        new_locks = list(prev_locks)
        certs_raw: Dict[Tuple[int, int], CoverCert] = {}
        newly_locked_slots: List[int] = []
        newly_locked_set: Set[int] = set()

        for idx in changed_slots:
            r = new_rules[idx]
            if r.action != "ALLOW" or r.box.is_empty():
                continue
            for q, fq in enumerate(policy.forbidden_boxes):
                risk = fq.intersect(r.box)
                if risk.is_empty():
                    continue
                stats["risky_instances_checked"] += 1
                status, cert, sstats = find_cover_cert(
                    risk_box=risk,
                    allow_slot=idx,
                    allow_prio=r.prio,
                    rules=new_rules,
                    current_locks=new_locks,
                    b=tier.b,
                    strategy=strategy,
                    node_budget=node_budget,
                )
                stats["solver_nodes"] += sstats.nodes_visited
                if status != "CERTIFIED" or cert is None:
                    return (status, None, None, None, stats)

                certs_raw[(idx, q)] = cert
                cited = cert.cited_slots()
                if len(cited) > 1:
                    stats["multi_deny_certs"] += 1
                if sstats.effective_depth > stats["max_eff_depth"]:
                    stats["max_eff_depth"] = sstats.effective_depth
                for j in sorted(cited):
                    if new_locks[j] == 0 and j not in newly_locked_set:
                        new_locks[j] = 1
                        newly_locked_set.add(j)
                        newly_locked_slots.append(j)
                        stats["new_locks_added"] += 1

        # Apply sequential atomic updates to R_aux_prev -> R_aux_new
        working_aux = prev_aux_tree.clone()
        aux_updates: List[DeltaAuxUpdate] = []
        for j in newly_locked_slots:
            old_l = prev_locks[j]
            old_salt = working_aux.salts[j]
            sibs = working_aux.get_proof(j)
            new_salt = _rand_salt(self._rng)
            working_aux.update_leaf(j, serialize_lock_bit(1), new_salt)
            aux_updates.append(
                DeltaAuxUpdate(
                    slot=j,
                    old_lock=old_l,
                    old_aux_salt=old_salt,
                    new_lock=1,
                    new_aux_salt=new_salt,
                    aux_siblings=sibs,
                )
            )

        # Open all cited leaves against FINAL cfg_tree and FINAL aux_tree
        risk_certs: DeltaProof.__annotations__["risk_certs"] = {}
        for key, cert in certs_raw.items():
            cited = cert.cited_slots()
            cfg_openings = {
                j: (new_rules[j], new_cfg_tree.salts[j], new_cfg_tree.get_proof(j))
                for j in cited
            }
            aux_openings = {
                j: (new_locks[j], working_aux.salts[j], working_aux.get_proof(j))
                for j in cited
            }
            risk_certs[key] = (cert, cfg_openings, aux_openings)

        proof = DeltaProof(
            snapshot=new_snapshot,
            prev_cfg_root=prev_cfg_tree.root,
            prev_aux_root=prev_aux_tree.root,
            new_aux_root=working_aux.root,
            tier=tier,
            slot_edits=slot_edits,
            aux_updates=aux_updates,
            risk_certs=risk_certs,
            prover_stats=stats,
        )
        return ("CERTIFIED", proof, working_aux, new_locks, stats)

    def prove_delta_light(
        self,
        prev_rules: Sequence[Rule],
        prev_cfg_tree: SaltedMerkleTree,
        prev_locks: Sequence[int],
        prev_aux_tree: SaltedMerkleTree,
        new_rules: Sequence[Rule],
        new_cfg_tree: SaltedMerkleTree,
        new_snapshot: SignedSnapshot,
        policy: Policy,
        tier: CircuitTier,
    ) -> Tuple[str, Optional[DeltaLightProof], Dict[str, int]]:
        """Generate a DELTA-Light proof (Conditions A + B + C: zero covering cert slots,
        R_aux unchanged, verified old_lock proofs and empty forbidden intersection on edited ALLOWs)."""
        n = len(new_rules)
        changed_slots = [i for i in range(n) if prev_rules[i].serialize() != new_rules[i].serialize()]
        stats: Dict[str, int] = {"changed_slots": len(changed_slots)}
        if len(changed_slots) > tier.k_max:
            return ("BATCH_EXCEEDS_K_MAX", None, stats)

        working_cfg = prev_cfg_tree.clone()
        slot_edits: List[DeltaSlotEdit] = []
        for idx in changed_slots:
            old_r = prev_rules[idx]
            new_r = new_rules[idx]
            old_p = prev_locks[idx]

            # Condition A: Eq. (2)
            if old_p == 1:
                if old_r.action != "DENY" or new_r.action != "DENY":
                    if new_r.action == "DUMMY":
                        return ("FALLBACK_DELETE_LOCKED_DENY", None, stats)
                    return ("FALLBACK_RETYPE_LOCKED_DENY", None, stats)
                if new_r.prio > old_r.prio:
                    return ("FALLBACK_DEMOTE_LOCKED_DENY", None, stats)
                if not new_r.box.contains(old_r.box):
                    return ("FALLBACK_NARROW_LOCKED_DENY", None, stats)

            # Condition B: final ALLOW must have empty intersection with all F_q
            if new_r.action == "ALLOW" and not new_r.box.is_empty():
                for fq in policy.forbidden_boxes:
                    if not fq.intersect(new_r.box).is_empty():
                        return ("REQUIRES_CERT_RISKY_ALLOW", None, stats)

            cfg_sibs = working_cfg.get_proof(idx)
            old_cfg_salt = working_cfg.salts[idx]
            new_cfg_salt = new_cfg_tree.salts[idx]
            working_cfg.update_leaf(idx, new_r.serialize(), new_cfg_salt)

            slot_edits.append(
                DeltaSlotEdit(
                    slot=idx,
                    old_rule=old_r,
                    old_cfg_salt=old_cfg_salt,
                    new_rule=new_r,
                    new_cfg_salt=new_cfg_salt,
                    cfg_siblings=cfg_sibs,
                    old_lock=old_p,
                    old_aux_salt=prev_aux_tree.salts[idx],
                    old_aux_siblings=prev_aux_tree.get_proof(idx),
                )
            )

        assert working_cfg.root == new_cfg_tree.root == new_snapshot.R_cfg
        proof = DeltaLightProof(
            snapshot=new_snapshot,
            prev_cfg_root=prev_cfg_tree.root,
            prev_aux_root=prev_aux_tree.root,
            tier=tier,
            slot_edits=slot_edits,
            prover_stats=stats,
        )
        return ("CERTIFIED", proof, stats)


class AuditVerifier:
    """Stateful verifier enforcing Spec v2.1 version, soundness, and leakage discipline."""

    def __init__(
        self,
        cp: ControlPlane,
        scope_id: str,
        N_tier: int,
        mode_policy: Literal["STRICT_CONTIGUOUS", "GAP_TOLERANT"] = "STRICT_CONTIGUOUS",
    ) -> None:
        self._cp = cp
        self.state = VerifierState(
            scope_id=scope_id,
            N_tier=N_tier,
            mode_policy=mode_policy,
        )
        self.leakage_log: List[LeakageRecord] = []

    def _log(
        self,
        snap: SignedSnapshot,
        policy: Policy,
        mode: Literal["FULL", "DELTA"],
        tier: CircuitTier,
        verdict: Literal["ACCEPT", "REJECT"],
        reason: str,
        new_aux_root: bytes,
        prev_cfg: Optional[bytes],
        prev_aux: Optional[bytes],
    ) -> None:
        self.leakage_log.append(
            LeakageRecord(
                scope_id=snap.scope_id,
                N_tier=snap.N_tier,
                ver=snap.ver,
                ts=snap.ts,
                policy_hash_hex=policy.policy_hash().hex()[:16],
                mode=mode,
                circuit_id=tier.circuit_id,
                b=tier.b,
                K_cov=tier.K_cov,
                k_max=tier.k_max,
                verdict=verdict,
                reason=reason,
                cfg_root_eq_prev=(None if prev_cfg is None else (snap.R_cfg == prev_cfg)),
                aux_root_eq_prev=(None if prev_aux is None else (new_aux_root == prev_aux)),
            )
        )

    def verify_full(
        self,
        proof: FullProof,
        policy: Policy,
    ) -> Tuple[bool, str, Dict[str, int]]:
        snap = proof.snapshot
        prev_cfg = self.state.R_cfg
        prev_aux = self.state.R_aux
        cost = {
            "full_leaf_hashes": 0,
            "merkle_path_checks": 0,
            "tree_nodes_checked": 0,
            "risk_boxes_scanned": 0,
        }

        def reject(reason: str) -> Tuple[bool, str, Dict[str, int]]:
            self._log(snap, policy, "FULL", proof.tier, "REJECT", reason, proof.aux_root, prev_cfg, prev_aux)
            return (False, reason, cost)

        if snap.scope_id != self.state.scope_id or snap.N_tier != self.state.N_tier:
            return reject("SCOPE_OR_TIER_MISMATCH")
        if not self._cp.verify_signature(snap):
            return reject("INVALID_CP_SIGNATURE")

        # Unified version check (Spec v2.1 §4.2 + GPT review item #1)
        is_gap = False
        if self.state.last_ver is not None:
            if snap.ver <= self.state.last_ver:
                return reject("NON_MONOTONIC_VERSION")
            if snap.ver != self.state.last_ver + 1:
                if self.state.mode_policy == "STRICT_CONTIGUOUS":
                    return reject("VERSION_GAP_REJECTED_STRICT")
                is_gap = True

        n = self.state.N_tier
        if (
            len(proof.rules) != n
            or len(proof.cfg_salts) != n
            or len(proof.aux_locks) != n
            or len(proof.aux_salts) != n
        ):
            return reject("INVALID_FULL_ARRAY_LENGTH")

        if any(p not in (0, 1) for p in proof.aux_locks):
            return reject("INVALID_LOCK_BIT_VALUE")

        # Reconstruct both full trees (mirrors full-tree hashing in Circom)
        cfg_tree = SaltedMerkleTree(
            TAG_CFG_LEAF,
            [r.serialize() for r in proof.rules],
            proof.cfg_salts,
        )
        aux_tree = SaltedMerkleTree(
            TAG_AUX_LEAF,
            [serialize_lock_bit(p) for p in proof.aux_locks],
            proof.aux_salts,
        )
        cost["full_leaf_hashes"] += 2 * n
        if cfg_tree.root != snap.R_cfg:
            return reject("CFG_ROOT_MISMATCH")
        if aux_tree.root != proof.aux_root:
            return reject("AUX_ROOT_MISMATCH")

        # Exhaustive direct risk binding across all (i, q)
        risky_count = 0
        for i, r in enumerate(proof.rules):
            for q, fq in enumerate(policy.forbidden_boxes):
                cost["risk_boxes_scanned"] += 1
                if r.action != "ALLOW" or r.box.is_empty():
                    continue
                risk = fq.intersect(r.box)
                if risk.is_empty():
                    continue
                risky_count += 1
                if risky_count > proof.tier.K_cov:
                    return reject("K_COV_EXCEEDED")
                if (i, q) not in proof.risk_certs:
                    return reject("MISSING_RISK_CERTIFICATE")
                cert, cfg_openings, aux_openings = proof.risk_certs[(i, q)]
                ok, creason, ccost = verify_cover_cert(
                    cert=cert,
                    root_risk_box=risk,
                    allow_slot=i,
                    allow_prio=r.prio,
                    cfg_root=snap.R_cfg,
                    aux_root=proof.aux_root,
                    cfg_openings=cfg_openings,
                    aux_openings=aux_openings,
                    expected_depth=proof.tier.b,
                )
                cost["tree_nodes_checked"] += ccost["tree_nodes_checked"]
                cost["merkle_path_checks"] += ccost["cfg_merkle_checks"] + ccost["aux_merkle_checks"]
                if not ok:
                    return reject(f"CERT_FAIL:{creason}")

        # Accept & update verifier state
        phash = policy.policy_hash()
        policy_changed = self.state.policy_hash is not None and self.state.policy_hash != phash
        if self.state.last_ver is None:
            self.state.contiguous_since = snap.ver
        elif is_gap:
            self.state.gaps.append((self.state.last_ver, snap.ver))
            self.state.contiguous_since = snap.ver
        elif policy_changed:
            self.state.contiguous_since = snap.ver

        self.state.current_safe = True
        self.state.last_ver = snap.ver
        self.state.R_cfg = snap.R_cfg
        self.state.R_aux = proof.aux_root
        self.state.policy_hash = phash

        self._log(snap, policy, "FULL", proof.tier, "ACCEPT", "OK", proof.aux_root, prev_cfg, prev_aux)
        return (True, "OK", cost)

    def verify_delta(
        self,
        proof: DeltaProof,
        policy: Policy,
    ) -> Tuple[bool, str, Dict[str, int]]:
        snap = proof.snapshot
        prev_cfg = self.state.R_cfg
        prev_aux = self.state.R_aux
        cost = {
            "full_leaf_hashes": 0,
            "merkle_path_checks": 0,
            "tree_nodes_checked": 0,
            "risk_boxes_scanned": 0,
        }

        def reject(reason: str) -> Tuple[bool, str, Dict[str, int]]:
            self._log(snap, policy, "DELTA", proof.tier, "REJECT", reason, proof.new_aux_root, prev_cfg, prev_aux)
            return (False, reason, cost)

        if not self.state.current_safe or self.state.last_ver is None or prev_cfg is None or prev_aux is None:
            return reject("NO_ACCEPTED_PREDECESSOR")
        if snap.scope_id != self.state.scope_id or snap.N_tier != self.state.N_tier:
            return reject("SCOPE_OR_TIER_MISMATCH")
        if policy.policy_hash() != self.state.policy_hash:
            return reject("POLICY_MISMATCH")
        if proof.prev_cfg_root != prev_cfg or proof.prev_aux_root != prev_aux:
            return reject("PREDECESSOR_ROOT_MISMATCH")
        if not self._cp.verify_signature(snap):
            return reject("INVALID_CP_SIGNATURE")
        # DELTA always requires contiguous predecessor version
        if snap.ver != self.state.last_ver + 1:
            return reject("DELTA_REQUIRES_CONTIGUOUS_VERSION")
        if len(proof.slot_edits) > proof.tier.k_max:
            return reject("EXCEEDS_K_MAX")

        # Phase A: sequential config single-leaf replacements + Eq. (2) monotonic preservation
        cur_cfg = prev_cfg
        seen_slots: Set[int] = set()
        final_edited: Dict[int, Rule] = {}

        for edit in proof.slot_edits:
            if not (0 <= edit.slot < self.state.N_tier):
                return reject("SLOT_OUT_OF_RANGE")
            if edit.slot in seen_slots:
                return reject("DUPLICATE_EDIT_SLOT")
            seen_slots.add(edit.slot)

            if edit.old_lock not in (0, 1):
                return reject("INVALID_OLD_LOCK_VALUE")

            # Open old_lock against R_aux_{t-1}
            cost["merkle_path_checks"] += 1
            if not SaltedMerkleTree.verify_proof(
                prev_aux,
                TAG_AUX_LEAF,
                edit.slot,
                serialize_lock_bit(edit.old_lock),
                edit.old_aux_salt,
                edit.old_aux_siblings,
            ):
                return reject("INVALID_OLD_AUX_PROOF")

            # Sequential replacement on R_cfg (2 path evaluations: verify old_root + compute new_root)
            cost["merkle_path_checks"] += 2
            nxt_cfg = SaltedMerkleTree.verify_and_apply_update(
                cur_cfg,
                TAG_CFG_LEAF,
                edit.slot,
                edit.old_rule.serialize(),
                edit.old_cfg_salt,
                edit.new_rule.serialize(),
                edit.new_cfg_salt,
                edit.cfg_siblings,
            )
            if nxt_cfg is None:
                return reject("INVALID_CFG_UPDATE_PROOF")

            # Equation (2): locked DENY monotonic preservation
            if edit.old_lock == 1:
                if edit.old_rule.action != "DENY" or edit.new_rule.action != "DENY":
                    return reject("LOCKED_DENY_ACTION_VIOLATION")
                if edit.new_rule.prio > edit.old_rule.prio:
                    return reject("LOCKED_DENY_PRIORITY_DEMOTION")
                if not edit.new_rule.box.contains(edit.old_rule.box):
                    return reject("LOCKED_DENY_BOX_NARROWED")

            cur_cfg = nxt_cfg
            final_edited[edit.slot] = edit.new_rule

        if cur_cfg != snap.R_cfg:
            return reject("FINAL_CFG_ROOT_MISMATCH")

        # Phase B (Part 1): monotonic atomic updates R_aux_{t-1} -> R_aux_t
        cur_aux = prev_aux
        for upd in proof.aux_updates:
            if not (0 <= upd.slot < self.state.N_tier):
                return reject("AUX_SLOT_OUT_OF_RANGE")
            if upd.old_lock not in (0, 1) or upd.new_lock not in (0, 1):
                return reject("INVALID_AUX_UPDATE_BIT")
            # Monotonicity: 1 -> 0 strictly forbidden on fast path
            if upd.old_lock == 1 and upd.new_lock == 0:
                return reject("AUX_UNLOCK_FORBIDDEN_IN_DELTA")
            cost["merkle_path_checks"] += 2
            nxt_aux = SaltedMerkleTree.verify_and_apply_update(
                cur_aux,
                TAG_AUX_LEAF,
                upd.slot,
                serialize_lock_bit(upd.old_lock),
                upd.old_aux_salt,
                serialize_lock_bit(upd.new_lock),
                upd.new_aux_salt,
                upd.aux_siblings,
            )
            if nxt_aux is None:
                return reject("INVALID_AUX_UPDATE_PROOF")
            cur_aux = nxt_aux

        if cur_aux != proof.new_aux_root:
            return reject("FINAL_AUX_ROOT_MISMATCH")

        # Phase B (Part 2): verify all edited slots whose final action is ALLOW against FINAL roots
        for slot, final_r in final_edited.items():
            if final_r.action != "ALLOW" or final_r.box.is_empty():
                continue
            for q, fq in enumerate(policy.forbidden_boxes):
                cost["risk_boxes_scanned"] += 1
                risk = fq.intersect(final_r.box)
                if risk.is_empty():
                    continue
                if (slot, q) not in proof.risk_certs:
                    return reject("MISSING_DELTA_RISK_CERT")
                cert, cfg_openings, aux_openings = proof.risk_certs[(slot, q)]
                ok, creason, ccost = verify_cover_cert(
                    cert=cert,
                    root_risk_box=risk,
                    allow_slot=slot,
                    allow_prio=final_r.prio,
                    cfg_root=snap.R_cfg,
                    aux_root=proof.new_aux_root,
                    cfg_openings=cfg_openings,
                    aux_openings=aux_openings,
                    expected_depth=proof.tier.b,
                )
                cost["tree_nodes_checked"] += ccost["tree_nodes_checked"]
                cost["merkle_path_checks"] += ccost["cfg_merkle_checks"] + ccost["aux_merkle_checks"]
                if not ok:
                    return reject(f"DELTA_CERT_FAIL:{creason}")

        # Accept & update verifier anchor
        self.state.current_safe = True
        self.state.last_ver = snap.ver
        self.state.R_cfg = snap.R_cfg
        self.state.R_aux = proof.new_aux_root

        self._log(snap, policy, "DELTA", proof.tier, "ACCEPT", "OK", proof.new_aux_root, prev_cfg, prev_aux)
        return (True, "OK", cost)

    def verify_delta_light(
        self,
        proof: DeltaLightProof,
        policy: Policy,
    ) -> Tuple[bool, str, Dict[str, int]]:
        """Verify DELTA-Light proof under the exact same state machine and I* invariant."""
        snap = proof.snapshot
        prev_cfg = self.state.R_cfg
        prev_aux = self.state.R_aux
        cost = {
            "full_leaf_hashes": 0,
            "merkle_path_checks": 0,
            "tree_nodes_checked": 0,
            "risk_boxes_scanned": 0,
        }

        def reject(reason: str) -> Tuple[bool, str, Dict[str, int]]:
            aux_r = prev_aux if prev_aux is not None else b"\x00" * 32
            self._log(snap, policy, "DELTA", proof.tier, "REJECT", reason, aux_r, prev_cfg, prev_aux)
            return (False, reason, cost)

        if not self.state.current_safe or self.state.last_ver is None or prev_cfg is None or prev_aux is None:
            return reject("NO_ACCEPTED_PREDECESSOR")
        if snap.scope_id != self.state.scope_id or snap.N_tier != self.state.N_tier:
            return reject("SCOPE_OR_TIER_MISMATCH")
        if policy.policy_hash() != self.state.policy_hash:
            return reject("POLICY_MISMATCH")
        if proof.prev_cfg_root != prev_cfg or proof.prev_aux_root != prev_aux:
            return reject("PREDECESSOR_ROOT_MISMATCH")
        if not self._cp.verify_signature(snap):
            return reject("INVALID_CP_SIGNATURE")
        if snap.ver != self.state.last_ver + 1:
            return reject("DELTA_REQUIRES_CONTIGUOUS_VERSION")
        if len(proof.slot_edits) > proof.tier.k_max:
            return reject("EXCEEDS_K_MAX")

        cur_cfg = prev_cfg
        seen_slots: Set[int] = set()
        for edit in proof.slot_edits:
            if not (0 <= edit.slot < self.state.N_tier):
                return reject("SLOT_OUT_OF_RANGE")
            if edit.slot in seen_slots:
                return reject("DUPLICATE_EDIT_SLOT")
            seen_slots.add(edit.slot)

            if edit.old_lock not in (0, 1):
                return reject("INVALID_OLD_LOCK_VALUE")
            cost["merkle_path_checks"] += 1
            if not SaltedMerkleTree.verify_proof(
                prev_aux,
                TAG_AUX_LEAF,
                edit.slot,
                serialize_lock_bit(edit.old_lock),
                edit.old_aux_salt,
                edit.old_aux_siblings,
            ):
                return reject("INVALID_OLD_AUX_PROOF")

            cost["merkle_path_checks"] += 2
            nxt_cfg = SaltedMerkleTree.verify_and_apply_update(
                cur_cfg,
                TAG_CFG_LEAF,
                edit.slot,
                edit.old_rule.serialize(),
                edit.old_cfg_salt,
                edit.new_rule.serialize(),
                edit.new_cfg_salt,
                edit.cfg_siblings,
            )
            if nxt_cfg is None:
                return reject("INVALID_CFG_UPDATE_PROOF")

            # Condition A: Eq. (2)
            if edit.old_lock == 1:
                if edit.old_rule.action != "DENY" or edit.new_rule.action != "DENY":
                    return reject("LOCKED_DENY_ACTION_VIOLATION")
                if edit.new_rule.prio > edit.old_rule.prio:
                    return reject("LOCKED_DENY_PRIORITY_DEMOTION")
                if not edit.new_rule.box.contains(edit.old_rule.box):
                    return reject("LOCKED_DENY_BOX_NARROWED")

            # Condition B: final ALLOW must have empty forbidden intersection
            if edit.new_rule.action == "ALLOW" and not edit.new_rule.box.is_empty():
                for fq in policy.forbidden_boxes:
                    cost["risk_boxes_scanned"] += 1
                    if not fq.intersect(edit.new_rule.box).is_empty():
                        return reject("LIGHT_FORBIDS_RISKY_ALLOW")

            cur_cfg = nxt_cfg

        if cur_cfg != snap.R_cfg:
            return reject("FINAL_CFG_ROOT_MISMATCH")

        # Condition C: R_aux unchanged
        self.state.current_safe = True
        self.state.last_ver = snap.ver
        self.state.R_cfg = snap.R_cfg
        self._log(snap, policy, "DELTA", proof.tier, "ACCEPT", "OK", prev_aux, prev_cfg, prev_aux)
        return (True, "OK", cost)
