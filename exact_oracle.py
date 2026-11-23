"""Strictly independent exact semantic reference oracle (Spec v2.1 Checkpoint 2).

IMPORTANT DISCIPLINE:
- This module MUST NOT import certificate.py or state_machine.py.
- It evaluates ground-truth First-Match Default-Deny ACL semantics directly
  via (1) brute-force packet enumeration on small domains and
  (2) exact 5D box subtraction on full 32-bit IPv4 / 16-bit port domains.
"""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from models import Box5D, Packet, Policy, Rule, PROTO_BOTH, PROTO_TCP, PROTO_UDP


def eval_packet(rules: Sequence[Rule], pkt: Packet) -> str:
    """Exact First-Match Default-Deny evaluation ordered by (prio, slot)."""
    active = [
        (r.prio, slot, r)
        for slot, r in enumerate(rules)
        if r.action != "DUMMY" and not r.box.is_empty()
    ]
    active.sort(key=lambda item: (item[0], item[1]))
    for _, _, r in active:
        if r.box.contains_packet(pkt):
            return r.action
    return "DENY"


def exact_box_diff(a: Box5D, b: Box5D) -> List[Box5D]:
    """Exact 5D set difference A \\ B returning pairwise-disjoint non-empty boxes."""
    if a.is_empty():
        return []
    inter = a.intersect(b)
    if inter.is_empty():
        return [a]

    pieces: List[Box5D] = []
    rem = a

    # 1. Peel protocol complement
    proto_rem = (rem.proto_mask & (~inter.proto_mask)) & PROTO_BOTH
    if proto_rem != 0:
        pieces.append(rem.with_proto(proto_rem))
        rem = rem.with_proto(inter.proto_mask)

    # 2. Peel each integer axis sequentially
    for axis in range(4):
        rl, ru = rem.axis_bounds(axis)
        il, iu = inter.axis_bounds(axis)
        if rl < il:
            pieces.append(rem.with_axis(axis, rl, il - 1))
            rem = rem.with_axis(axis, il, ru)
            rl = il
        if ru > iu:
            pieces.append(rem.with_axis(axis, iu + 1, ru))
            rem = rem.with_axis(axis, rl, iu)

    # Remaining rem equals inter and is discarded.
    return [p for p in pieces if not p.is_empty()]


def exact_safe_box_subtract(
    rules: Sequence[Rule],
    policy: Policy,
) -> Tuple[bool, Optional[Packet]]:
    """Exact semantic safety check over full 5D space via residual box subtraction.

    Returns:
      (True, None) iff every x in F(P) evaluates to DENY under First-Match Default-Deny.
      (False, witness_pkt) if some x in F(P) evaluates to ALLOW, with self-checked witness_pkt.
    """
    active = [
        (r.prio, slot, r)
        for slot, r in enumerate(rules)
        if r.action != "DUMMY" and not r.box.is_empty()
    ]
    active.sort(key=lambda item: (item[0], item[1]))

    for fq in policy.forbidden_boxes:
        if fq.is_empty():
            continue
        pending: List[Box5D] = [fq]
        for _, _, r in active:
            if not pending:
                break
            if r.action == "ALLOW":
                for pbox in pending:
                    hit = pbox.intersect(r.box)
                    if not hit.is_empty():
                        pkt = hit.sample_packet()
                        assert pkt is not None
                        # Self-check against packet evaluator
                        assert eval_packet(rules, pkt) == "ALLOW", (
                            f"Oracle internal inconsistency on witness {pkt}"
                        )
                        return (False, pkt)
            elif r.action == "DENY":
                next_pending: List[Box5D] = []
                for pbox in pending:
                    next_pending.extend(exact_box_diff(pbox, r.box))
                pending = next_pending

    return (True, None)


def exact_safe_exhaustive(
    rules: Sequence[Rule],
    policy: Policy,
    domain: Box5D,
) -> Tuple[bool, Optional[Packet]]:
    """Brute-force packet-by-packet enumeration on small bounded domains."""
    for fq in policy.forbidden_boxes:
        target = fq.intersect(domain)
        if target.is_empty():
            continue
        protos = []
        if target.proto_mask & PROTO_TCP:
            protos.append(PROTO_TCP)
        if target.proto_mask & PROTO_UDP:
            protos.append(PROTO_UDP)
        for src in range(target.src_l, target.src_u + 1):
            for dst in range(target.dst_l, target.dst_u + 1):
                for sp in range(target.sp_l, target.sp_u + 1):
                    for dp in range(target.dp_l, target.dp_u + 1):
                        for proto in protos:
                            pkt = Packet(src, dst, sp, dp, proto)
                            if eval_packet(rules, pkt) == "ALLOW":
                                return (False, pkt)
    return (True, None)
