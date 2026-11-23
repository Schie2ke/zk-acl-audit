"""Depth-b recursive axis-aligned 5D covering certificate solver and
circuit-mirrored verifier (Spec v2.1 §2.3 & Checkpoint 2).

IMPORTANT DISCIPLINE:
- Completely independent of exact_oracle.py (must never import exact_oracle).
- Verifier strictly mirrors future Circom arithmetic/Merkle constraints.
- Distinguishes CERTIFIED, PROVEN_NO_CERT_AT_DEPTH_B, and SEARCH_BUDGET_EXCEEDED.
- Supports two strictly online certificate selection strategies:
    * 'greedy_first'
    * 'lock_reuse_first'
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple, Union

from models import (
    Box5D,
    EMPTY_BOX,
    PROTO_BOTH,
    PROTO_TCP,
    PROTO_UDP,
    Rule,
    SaltedMerkleTree,
    TAG_AUX_LEAF,
    TAG_CFG_LEAF,
    rule_precedes,
    serialize_lock_bit,
)

SplitKind = Literal["INT_AXIS", "PROTO_AXIS", "TRIVIAL_EMPTY_RIGHT"]
CertStatus = Literal[
    "CERTIFIED",
    "PROVEN_NO_CERT_AT_DEPTH_B",
    "SEARCH_BUDGET_EXCEEDED",
]
StrategyType = Literal["greedy_first", "lock_reuse_first"]


@dataclass(frozen=True)
class CertLeaf:
    box: Box5D
    is_empty: bool
    cite_slot: Optional[int]


@dataclass(frozen=True)
class CertNode:
    box: Box5D
    split_kind: SplitKind
    axis: int  # 0..3 for INT_AXIS, -1 otherwise
    split_point: int  # valid for INT_AXIS, 0 otherwise
    left: Union["CertNode", CertLeaf]
    right: Union["CertNode", CertLeaf]


@dataclass(frozen=True)
class CoverCert:
    depth: int
    root: Union[CertNode, CertLeaf]

    def cited_slots(self) -> Set[int]:
        slots: Set[int] = set()

        def walk(node: Union[CertNode, CertLeaf]) -> None:
            if isinstance(node, CertLeaf):
                if not node.is_empty and node.cite_slot is not None:
                    slots.add(node.cite_slot)
            else:
                walk(node.left)
                walk(node.right)

        walk(self.root)
        return slots

    def non_empty_leaf_count(self) -> int:
        count = 0

        def walk(node: Union[CertNode, CertLeaf]) -> None:
            nonlocal count
            if isinstance(node, CertLeaf):
                if not node.is_empty:
                    count += 1
            else:
                walk(node.left)
                walk(node.right)

        walk(self.root)
        return count

    def effective_depth(self) -> int:
        """Minimum tree depth actually needed (ignoring TRIVIAL_EMPTY_RIGHT padding)."""

        def walk(node: Union[CertNode, CertLeaf]) -> int:
            if isinstance(node, CertLeaf):
                return 0
            if node.split_kind == "TRIVIAL_EMPTY_RIGHT":
                return walk(node.left)
            return 1 + max(walk(node.left), walk(node.right))

        return walk(self.root)


@dataclass
class SolverStats:
    nodes_visited: int = 0
    budget_hit: bool = False
    locked_only_succeeded: bool = False
    effective_depth: int = 0
    non_empty_leaves: int = 0
    distinct_denies_used: int = 0


def _pad_empty(depth: int) -> Union[CertNode, CertLeaf]:
    if depth == 0:
        return CertLeaf(box=EMPTY_BOX, is_empty=True, cite_slot=None)
    child = _pad_empty(depth - 1)
    return CertNode(
        box=EMPTY_BOX,
        split_kind="TRIVIAL_EMPTY_RIGHT",
        axis=-1,
        split_point=0,
        left=child,
        right=child,
    )


def _pad_single_leaf(box: Box5D, cite_slot: int, depth: int) -> Union[CertNode, CertLeaf]:
    if depth == 0:
        return CertLeaf(box=box, is_empty=False, cite_slot=cite_slot)
    return CertNode(
        box=box,
        split_kind="TRIVIAL_EMPTY_RIGHT",
        axis=-1,
        split_point=0,
        left=_pad_single_leaf(box, cite_slot, depth - 1),
        right=_pad_empty(depth - 1),
    )


def _bounding_box_can_cover(box: Box5D, cands: Sequence[Tuple[int, Rule]]) -> bool:
    """Fast sound necessary condition: union bounding box of candidates must contain box."""
    if not cands:
        return False
    min_src = min(r.box.src_l for _, r in cands)
    max_src = max(r.box.src_u for _, r in cands)
    if min_src > box.src_l or max_src < box.src_u:
        return False
    min_dst = min(r.box.dst_l for _, r in cands)
    max_dst = max(r.box.dst_u for _, r in cands)
    if min_dst > box.dst_l or max_dst < box.dst_u:
        return False
    min_sp = min(r.box.sp_l for _, r in cands)
    max_sp = max(r.box.sp_u for _, r in cands)
    if min_sp > box.sp_l or max_sp < box.sp_u:
        return False
    min_dp = min(r.box.dp_l for _, r in cands)
    max_dp = max(r.box.dp_u for _, r in cands)
    if min_dp > box.dp_l or max_dp < box.dp_u:
        return False
    proto_union = 0
    for _, r in cands:
        proto_union |= r.box.proto_mask
    if (proto_union & box.proto_mask) != box.proto_mask:
        return False
    return True


def _pick_single_cover(
    box: Box5D,
    cands: Sequence[Tuple[int, Rule]],
    current_locks: Sequence[int],
    strategy: StrategyType,
) -> Optional[int]:
    winners = [(slot, r) for slot, r in cands if r.box.contains(box)]
    if not winners:
        return None
    if strategy == "lock_reuse_first":
        # Strictly prefer already-locked DENYs, then wider volume, then higher priority
        winners.sort(key=lambda item: (0 if current_locks[item[0]] == 1 else 1, -item[1].box.volume(), item[1].prio, item[0]))
    else:
        # greedy_first: lock-oblivious, prefer earliest/widest covering DENY
        winners.sort(key=lambda item: (item[1].prio, item[0], -item[1].box.volume()))
    return winners[0][0]


def _search_recursive(
    box: Box5D,
    cands: Sequence[Tuple[int, Rule]],
    depth: int,
    current_locks: Sequence[int],
    strategy: StrategyType,
    budget_state: List[int],  # [nodes_visited, node_budget, budget_hit_flag]
) -> Optional[Union[CertNode, CertLeaf]]:
    if box.is_empty():
        return _pad_empty(depth)

    if budget_state[0] >= budget_state[1]:
        budget_state[2] = 1
        return None
    budget_state[0] += 1

    # Filter candidates that actually intersect this sub-box
    local_cands = [(slot, r) for slot, r in cands if not r.box.intersect(box).is_empty()]
    if not local_cands:
        return None

    # Base / immediate single-DENY cover check
    single_slot = _pick_single_cover(box, local_cands, current_locks, strategy)
    if single_slot is not None:
        return _pad_single_leaf(box, single_slot, depth)

    if depth == 0:
        return None

    if not _bounding_box_can_cover(box, local_cands):
        return None

    # Generate all canonical splits (complete over all axis-aligned binary splits)
    splits: List[Tuple[int, SplitKind, int, int, Box5D, Box5D]] = []

    # Protocol split if box spans both TCP and UDP and some candidate distinguishes them
    if box.proto_mask == PROTO_BOTH and any(r.box.proto_mask != PROTO_BOTH for _, r in local_cands):
        b_l = box.with_proto(PROTO_TCP)
        b_r = box.with_proto(PROTO_UDP)
        score = _score_split(b_l, b_r, local_cands, current_locks, strategy)
        splits.append((score, "PROTO_AXIS", -1, 0, b_l, b_r))

    # Integer axis canonical boundary cutpoints
    for ax in range(4):
        bl, bu = box.axis_bounds(ax)
        if bl >= bu:
            continue
        cutpoints: Set[int] = set()
        for _, r in local_cands:
            cl, cu = r.box.axis_bounds(ax)
            if bl <= cl - 1 < bu:
                cutpoints.add(cl - 1)
            if bl <= cu < bu:
                cutpoints.add(cu)
        for s in cutpoints:
            b_l = box.with_axis(ax, bl, s)
            b_r = box.with_axis(ax, s + 1, bu)
            score = _score_split(b_l, b_r, local_cands, current_locks, strategy)
            splits.append((score, "INT_AXIS", ax, s, b_l, b_r))

    # Higher score first
    splits.sort(key=lambda item: -item[0])

    for _, skind, ax, s, b_l, b_r in splits:
        if budget_state[0] >= budget_state[1]:
            budget_state[2] = 1
            return None
        left_sub = _search_recursive(b_l, local_cands, depth - 1, current_locks, strategy, budget_state)
        if left_sub is None:
            continue
        right_sub = _search_recursive(b_r, local_cands, depth - 1, current_locks, strategy, budget_state)
        if right_sub is None:
            continue
        return CertNode(
            box=box,
            split_kind=skind,
            axis=ax,
            split_point=s,
            left=left_sub,
            right=right_sub,
        )

    return None


def _score_split(
    b_l: Box5D,
    b_r: Box5D,
    cands: Sequence[Tuple[int, Rule]],
    current_locks: Sequence[int],
    strategy: StrategyType,
) -> int:
    """Heuristic ordering over canonical splits (preserves exact completeness)."""
    score = 0
    l_single_locked = False
    l_single_any = False
    r_single_locked = False
    r_single_any = False
    l_count = 0
    r_count = 0

    for slot, r in cands:
        if r.box.contains(b_l):
            l_single_any = True
            if current_locks[slot] == 1:
                l_single_locked = True
        if r.box.contains(b_r):
            r_single_any = True
            if current_locks[slot] == 1:
                r_single_locked = True
        if not r.box.intersect(b_l).is_empty():
            l_count += 1
        if not r.box.intersect(b_r).is_empty():
            r_count += 1

    if l_single_any and r_single_any:
        score += 10000
    elif l_single_any or r_single_any:
        score += 3000

    if strategy == "lock_reuse_first":
        if l_single_locked:
            score += 2000
        if r_single_locked:
            score += 2000

    # Prefer splits that reduce candidate entanglement on both sides
    score -= (l_count + r_count) * 10
    return score


def find_cover_cert(
    risk_box: Box5D,
    allow_slot: int,
    allow_prio: int,
    rules: Sequence[Rule],
    current_locks: Sequence[int],
    b: int,
    strategy: StrategyType = "lock_reuse_first",
    node_budget: int = 2000,
) -> Tuple[CertStatus, Optional[CoverCert], SolverStats]:
    """Bounded online solver for depth-b binary axis-split 5D covering certificates."""
    stats = SolverStats()
    if risk_box.is_empty():
        cert = CoverCert(depth=b, root=_pad_empty(b))
        return ("CERTIFIED", cert, stats)

    all_cands = [
        (slot, r)
        for slot, r in enumerate(rules)
        if r.action == "DENY"
        and rule_precedes(r.prio, slot, allow_prio, allow_slot)
        and not r.box.intersect(risk_box).is_empty()
    ]
    if not all_cands:
        return ("PROVEN_NO_CERT_AT_DEPTH_B", None, stats)

    # For lock_reuse_first: Phase 1 attempts covering using ONLY already-locked DENYs first
    if strategy == "lock_reuse_first":
        locked_cands = [(slot, r) for slot, r in all_cands if current_locks[slot] == 1]
        if locked_cands:
            bstate1 = [0, max(200, node_budget // 3), 0]
            root1 = _search_recursive(risk_box, locked_cands, b, current_locks, strategy, bstate1)
            stats.nodes_visited += bstate1[0]
            if root1 is not None:
                cert = CoverCert(depth=b, root=root1)
                stats.locked_only_succeeded = True
                stats.effective_depth = cert.effective_depth()
                stats.non_empty_leaves = cert.non_empty_leaf_count()
                stats.distinct_denies_used = len(cert.cited_slots())
                return ("CERTIFIED", cert, stats)

    # Full candidate search (Phase 2 for lock_reuse_first, sole phase for greedy_first)
    bstate2 = [0, node_budget, 0]
    root2 = _search_recursive(risk_box, all_cands, b, current_locks, strategy, bstate2)
    stats.nodes_visited += bstate2[0]
    stats.budget_hit = bool(bstate2[2])

    if root2 is not None:
        cert = CoverCert(depth=b, root=root2)
        stats.effective_depth = cert.effective_depth()
        stats.non_empty_leaves = cert.non_empty_leaf_count()
        stats.distinct_denies_used = len(cert.cited_slots())
        return ("CERTIFIED", cert, stats)

    if stats.budget_hit:
        return ("SEARCH_BUDGET_EXCEEDED", None, stats)
    return ("PROVEN_NO_CERT_AT_DEPTH_B", None, stats)


def verify_cover_cert(
    cert: CoverCert,
    root_risk_box: Box5D,
    allow_slot: int,
    allow_prio: int,
    cfg_root: bytes,
    aux_root: bytes,
    cfg_openings: Dict[int, Tuple[Rule, bytes, Tuple[bytes, ...]]],
    aux_openings: Dict[int, Tuple[int, bytes, Tuple[bytes, ...]]],
    expected_depth: int,
) -> Tuple[bool, str, Dict[str, int]]:
    """Circuit-mirrored verifier for CoverCert.

    Checks:
      1. Fixed depth == expected_depth and root box == root_risk_box.
      2. Every internal node satisfies exact geometric partition B_v <= B_L U B_R.
      3. Every non-empty leaf cites a DENY verified in cfg_root with strict priority
         (deny.prio, cite_slot) < (allow_prio, allow_slot), full 5D containment,
         and verified lock bit p == 1 in aux_root.
    """
    cost = {"tree_nodes_checked": 0, "cfg_merkle_checks": 0, "aux_merkle_checks": 0}

    if cert.depth != expected_depth:
        return (False, "CERT_DEPTH_MISMATCH", cost)
    if cert.root.box.canonical() != root_risk_box.canonical():
        return (False, "CERT_ROOT_BOX_MISMATCH", cost)

    def check_node(node: Union[CertNode, CertLeaf], rem_depth: int) -> Tuple[bool, str]:
        cost["tree_nodes_checked"] += 1
        if rem_depth == 0:
            if not isinstance(node, CertLeaf):
                return (False, "EXPECTED_LEAF_AT_BOTTOM")
            if node.is_empty:
                if not node.box.is_empty() or node.cite_slot is not None:
                    return (False, "INVALID_EMPTY_LEAF")
                return (True, "OK")
            # Non-empty leaf check
            if node.box.is_empty() or node.cite_slot is None:
                return (False, "INVALID_NONEMPTY_LEAF")
            j = node.cite_slot
            if j not in cfg_openings or j not in aux_openings:
                return (False, "MISSING_LEAF_OPENING")

            deny_rule, cfg_salt, cfg_sibs = cfg_openings[j]
            cost["cfg_merkle_checks"] += 1
            if not SaltedMerkleTree.verify_proof(
                cfg_root, TAG_CFG_LEAF, j, deny_rule.serialize(), cfg_salt, cfg_sibs
            ):
                return (False, "INVALID_CFG_OPENING")

            if deny_rule.action != "DENY":
                return (False, "CITED_RULE_NOT_DENY")
            if not rule_precedes(deny_rule.prio, j, allow_prio, allow_slot):
                return (False, "CITED_DENY_NOT_HIGHER_PRIORITY")
            if not deny_rule.box.contains(node.box):
                return (False, "CITED_DENY_5D_CONTAINMENT_FAIL")

            lock_val, aux_salt, aux_sibs = aux_openings[j]
            cost["aux_merkle_checks"] += 1
            if lock_val != 1:
                return (False, "CITED_DENY_NOT_LOCKED")
            if not SaltedMerkleTree.verify_proof(
                aux_root, TAG_AUX_LEAF, j, serialize_lock_bit(lock_val), aux_salt, aux_sibs
            ):
                return (False, "INVALID_AUX_OPENING")
            return (True, "OK")

        # Internal node
        if not isinstance(node, CertNode):
            return (False, "PREMATURE_LEAF")

        bv = node.box.canonical()
        bl = node.left.box.canonical()
        br = node.right.box.canonical()

        if node.split_kind == "TRIVIAL_EMPTY_RIGHT":
            if bl != bv or not br.is_empty():
                return (False, "INVALID_TRIVIAL_SPLIT")
        elif node.split_kind == "PROTO_AXIS":
            if bv.is_empty():
                if not bl.is_empty() or not br.is_empty():
                    return (False, "INVALID_EMPTY_PROTO_SPLIT")
            else:
                if (
                    (bl.src_l, bl.src_u, bl.dst_l, bl.dst_u, bl.sp_l, bl.sp_u, bl.dp_l, bl.dp_u)
                    != (bv.src_l, bv.src_u, bv.dst_l, bv.dst_u, bv.sp_l, bv.sp_u, bv.dp_l, bv.dp_u)
                    and not bl.is_empty()
                ):
                    return (False, "PROTO_SPLIT_LEFT_INT_MISMATCH")
                if (
                    (br.src_l, br.src_u, br.dst_l, br.dst_u, br.sp_l, br.sp_u, br.dp_l, br.dp_u)
                    != (bv.src_l, bv.src_u, bv.dst_l, bv.dst_u, bv.sp_l, bv.sp_u, bv.dp_l, bv.dp_u)
                    and not br.is_empty()
                ):
                    return (False, "PROTO_SPLIT_RIGHT_INT_MISMATCH")
                union_proto = (0 if bl.is_empty() else bl.proto_mask) | (0 if br.is_empty() else br.proto_mask)
                if (union_proto & PROTO_BOTH) != (bv.proto_mask & PROTO_BOTH):
                    return (False, "PROTO_SPLIT_COVERAGE_FAIL")
        elif node.split_kind == "INT_AXIS":
            ax = node.axis
            s = node.split_point
            if ax not in (0, 1, 2, 3):
                return (False, "INVALID_SPLIT_AXIS")
            if bv.is_empty():
                if not bl.is_empty() or not br.is_empty():
                    return (False, "INVALID_EMPTY_INT_SPLIT")
            else:
                vl, vu = bv.axis_bounds(ax)
                if not (vl <= s < vu):
                    return (False, "SPLIT_POINT_OUT_OF_RANGE")
                expected_l = bv.with_axis(ax, vl, s)
                expected_r = bv.with_axis(ax, s + 1, vu)
                if bl != expected_l or br != expected_r:
                    return (False, "INT_SPLIT_CHILD_BOX_MISMATCH")
        else:
            return (False, "UNKNOWN_SPLIT_KIND")

        ok_l, msg_l = check_node(node.left, rem_depth - 1)
        if not ok_l:
            return (False, msg_l)
        return check_node(node.right, rem_depth - 1)

    ok, reason = check_node(cert.root, expected_depth)
    return (ok, reason, cost)
