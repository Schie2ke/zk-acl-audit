"""Core data models, canonical encodings, and domain-separated salted Merkle tree
for zk-firewall-audit (Checkpoint 2 reference implementation, Spec v2.1).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import struct
from typing import Literal, Optional, Sequence, Tuple

# Protocol encoding:
# Single packet has proto in {PROTO_TCP, PROTO_UDP}.
# Rule match set has proto_mask subset of {PROTO_TCP, PROTO_UDP} (2-bit bitmask).
PROTO_EMPTY = 0b00
PROTO_TCP = 0b01
PROTO_UDP = 0b10
PROTO_BOTH = 0b11

IPV4_MAX = (1 << 32) - 1
PORT_MAX = (1 << 16) - 1

ActionType = Literal["ALLOW", "DENY", "DUMMY"]
ACTION_TO_CODE = {"DUMMY": 0, "DENY": 1, "ALLOW": 2}
CODE_TO_ACTION = {0: "DUMMY", 1: "DENY", 2: "ALLOW"}

# Explicit domain-separation tags (Spec v2.1 §3.3)
TAG_CFG_LEAF = b"ZKFW:v2.1:CFG_LEAF:"
TAG_AUX_LEAF = b"ZKFW:v2.1:AUX_LEAF:"
TAG_NODE = b"ZKFW:v2.1:MERKLE_NODE:"
TAG_POLICY = b"ZKFW:v2.1:POLICY:"
TAG_SNAP = b"ZKFW:v2.1:SNAPSHOT:"


@dataclass(frozen=True)
class Packet:
    src: int
    dst: int
    sp: int
    dp: int
    proto: int  # PROTO_TCP or PROTO_UDP

    def __post_init__(self) -> None:
        if self.proto not in (PROTO_TCP, PROTO_UDP):
            raise ValueError(f"Packet proto must be TCP(1) or UDP(2), got {self.proto}")


@dataclass(frozen=True)
class Box5D:
    """Axis-aligned 5D hyper-rectangle over (src, dst, sp, dp, proto_set)."""

    src_l: int
    src_u: int
    dst_l: int
    dst_u: int
    sp_l: int
    sp_u: int
    dp_l: int
    dp_u: int
    proto_mask: int  # 2-bit subset of {TCP, UDP}

    def is_empty(self) -> bool:
        return (
            self.src_l > self.src_u
            or self.dst_l > self.dst_u
            or self.sp_l > self.sp_u
            or self.dp_l > self.dp_u
            or (self.proto_mask & PROTO_BOTH) == 0
        )

    def canonical(self) -> "Box5D":
        if self.is_empty():
            return EMPTY_BOX
        return Box5D(
            self.src_l,
            self.src_u,
            self.dst_l,
            self.dst_u,
            self.sp_l,
            self.sp_u,
            self.dp_l,
            self.dp_u,
            self.proto_mask & PROTO_BOTH,
        )

    def intersect(self, other: "Box5D") -> "Box5D":
        if self.is_empty() or other.is_empty():
            return EMPTY_BOX
        res = Box5D(
            max(self.src_l, other.src_l),
            min(self.src_u, other.src_u),
            max(self.dst_l, other.dst_l),
            min(self.dst_u, other.dst_u),
            max(self.sp_l, other.sp_l),
            min(self.sp_u, other.sp_u),
            max(self.dp_l, other.dp_l),
            min(self.dp_u, other.dp_u),
            (self.proto_mask & other.proto_mask) & PROTO_BOTH,
        )
        return EMPTY_BOX if res.is_empty() else res

    def contains(self, other: "Box5D") -> bool:
        if other.is_empty():
            return True
        if self.is_empty():
            return False
        return (
            self.src_l <= other.src_l
            and other.src_u <= self.src_u
            and self.dst_l <= other.dst_l
            and other.dst_u <= self.dst_u
            and self.sp_l <= other.sp_l
            and other.sp_u <= self.sp_u
            and self.dp_l <= other.dp_l
            and other.dp_u <= self.dp_u
            and ((other.proto_mask & self.proto_mask) == (other.proto_mask & PROTO_BOTH))
        )

    def contains_packet(self, pkt: Packet) -> bool:
        if self.is_empty():
            return False
        return (
            self.src_l <= pkt.src <= self.src_u
            and self.dst_l <= pkt.dst <= self.dst_u
            and self.sp_l <= pkt.sp <= self.sp_u
            and self.dp_l <= pkt.dp <= self.dp_u
            and (self.proto_mask & pkt.proto) != 0
        )

    def sample_packet(self) -> Optional[Packet]:
        if self.is_empty():
            return None
        proto = PROTO_TCP if (self.proto_mask & PROTO_TCP) else PROTO_UDP
        return Packet(self.src_l, self.dst_l, self.sp_l, self.dp_l, proto)

    def axis_bounds(self, axis: int) -> Tuple[int, int]:
        if axis == 0:
            return (self.src_l, self.src_u)
        if axis == 1:
            return (self.dst_l, self.dst_u)
        if axis == 2:
            return (self.sp_l, self.sp_u)
        if axis == 3:
            return (self.dp_l, self.dp_u)
        raise ValueError(f"Invalid integer axis: {axis}")

    def with_axis(self, axis: int, new_l: int, new_u: int) -> "Box5D":
        if axis == 0:
            res = Box5D(new_l, new_u, self.dst_l, self.dst_u, self.sp_l, self.sp_u, self.dp_l, self.dp_u, self.proto_mask)
        elif axis == 1:
            res = Box5D(self.src_l, self.src_u, new_l, new_u, self.sp_l, self.sp_u, self.dp_l, self.dp_u, self.proto_mask)
        elif axis == 2:
            res = Box5D(self.src_l, self.src_u, self.dst_l, self.dst_u, new_l, new_u, self.dp_l, self.dp_u, self.proto_mask)
        elif axis == 3:
            res = Box5D(self.src_l, self.src_u, self.dst_l, self.dst_u, self.sp_l, self.sp_u, new_l, new_u, self.proto_mask)
        else:
            raise ValueError(f"Invalid integer axis: {axis}")
        return res.canonical()

    def with_proto(self, new_proto_mask: int) -> "Box5D":
        return Box5D(
            self.src_l,
            self.src_u,
            self.dst_l,
            self.dst_u,
            self.sp_l,
            self.sp_u,
            self.dp_l,
            self.dp_u,
            new_proto_mask & PROTO_BOTH,
        ).canonical()

    def volume(self) -> int:
        if self.is_empty():
            return 0
        pc = (1 if (self.proto_mask & PROTO_TCP) else 0) + (1 if (self.proto_mask & PROTO_UDP) else 0)
        return (
            (self.src_u - self.src_l + 1)
            * (self.dst_u - self.dst_l + 1)
            * (self.sp_u - self.sp_l + 1)
            * (self.dp_u - self.dp_l + 1)
            * pc
        )

    def serialize(self) -> bytes:
        c = self.canonical()
        return struct.pack(
            ">IIIIHHHHB",
            c.src_l,
            c.src_u,
            c.dst_l,
            c.dst_u,
            c.sp_l,
            c.sp_u,
            c.dp_l,
            c.dp_u,
            c.proto_mask & PROTO_BOTH,
        )


EMPTY_BOX = Box5D(1, 0, 1, 0, 1, 0, 1, 0, PROTO_EMPTY)


@dataclass(frozen=True)
class Rule:
    prio: int
    action: ActionType
    box: Box5D

    def canonical(self) -> "Rule":
        if self.action == "DUMMY":
            return DUMMY_RULE
        return Rule(self.prio, self.action, self.box.canonical())

    def serialize(self) -> bytes:
        c = self.canonical()
        return struct.pack(">IB", c.prio, ACTION_TO_CODE[c.action]) + c.box.serialize()


DUMMY_RULE = Rule(prio=0, action="DUMMY", box=EMPTY_BOX)


def rule_precedes(prio_j: int, slot_j: int, prio_i: int, slot_i: int) -> bool:
    """Strict lexicographical total order (prio, slot)."""
    return (prio_j < prio_i) or (prio_j == prio_i and slot_j < slot_i)


def ipv4_to_int(ip: str) -> int:
    parts = [int(p) for p in ip.split(".")]
    assert len(parts) == 4 and all(0 <= p <= 255 for p in parts)
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def cidr_to_range(cidr: str) -> Tuple[int, int]:
    ip_str, prefix_str = cidr.split("/")
    prefix = int(prefix_str)
    assert 0 <= prefix <= 32
    base = ipv4_to_int(ip_str)
    if prefix == 0:
        return (0, IPV4_MAX)
    mask = ((1 << prefix) - 1) << (32 - prefix)
    lo = base & mask
    hi = lo | ((1 << (32 - prefix)) - 1)
    return (lo, hi)


def non_rfc1918_ipv4_intervals() -> Tuple[Tuple[int, int], ...]:
    """Exact 4 contiguous intervals forming IPv4 \\ (10/8 U 172.16/12 U 192.168/16).
    Note: strictly termed 'non-RFC1918' (includes loopback/CGNAT/special ranges per IANA).
    """
    return (
        (ipv4_to_int("0.0.0.0"), ipv4_to_int("9.255.255.255")),
        (ipv4_to_int("11.0.0.0"), ipv4_to_int("172.15.255.255")),
        (ipv4_to_int("172.32.0.0"), ipv4_to_int("192.167.255.255")),
        (ipv4_to_int("192.169.0.0"), ipv4_to_int("255.255.255.255")),
    )


@dataclass(frozen=True)
class Policy:
    name: str
    forbidden_boxes: Tuple[Box5D, ...]

    def policy_hash(self) -> bytes:
        h = hashlib.sha256()
        h.update(TAG_POLICY)
        h.update(struct.pack(">I", len(self.forbidden_boxes)))
        for b in self.forbidden_boxes:
            h.update(b.serialize())
        return h.digest()


def serialize_lock_bit(lock_bit: int) -> bytes:
    if lock_bit not in (0, 1):
        raise ValueError(f"Lock bit must be 0 or 1, got {lock_bit}")
    return struct.pack(">B", lock_bit)


def hash_leaf(leaf_tag: bytes, idx: int, payload: bytes, salt: bytes) -> bytes:
    if len(salt) != 16:
        raise ValueError("Salt must be 16 bytes")
    h = hashlib.sha256()
    h.update(leaf_tag)
    h.update(struct.pack(">I", idx))
    h.update(payload)
    h.update(salt)
    return h.digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(TAG_NODE)
    h.update(left)
    h.update(right)
    return h.digest()


class SaltedMerkleTree:
    """Fixed-depth power-of-2 salted Merkle tree with explicit domain separation."""

    def __init__(
        self,
        leaf_tag: bytes,
        payloads: Sequence[bytes],
        salts: Sequence[bytes],
    ) -> None:
        n = len(payloads)
        if n == 0 or (n & (n - 1)) != 0:
            raise ValueError(f"Capacity must be a power of 2, got {n}")
        if len(salts) != n:
            raise ValueError("Payloads and salts must have equal length")
        self.leaf_tag = leaf_tag
        self.n = n
        self.depth = n.bit_length() - 1
        self.payloads = list(payloads)
        self.salts = list(salts)

        # Build levels[0] = leaves, levels[depth] = [root]
        self.levels: list[list[bytes]] = []
        leaves = [hash_leaf(leaf_tag, i, self.payloads[i], self.salts[i]) for i in range(n)]
        self.levels.append(leaves)
        cur = leaves
        while len(cur) > 1:
            nxt = [hash_node(cur[2 * j], cur[2 * j + 1]) for j in range(len(cur) // 2)]
            self.levels.append(nxt)
            cur = nxt

    @property
    def root(self) -> bytes:
        return self.levels[self.depth][0]

    def clone(self) -> "SaltedMerkleTree":
        return SaltedMerkleTree(self.leaf_tag, list(self.payloads), list(self.salts))

    def get_proof(self, idx: int) -> Tuple[bytes, ...]:
        if not (0 <= idx < self.n):
            raise IndexError(idx)
        siblings = []
        pos = idx
        for lvl in range(self.depth):
            sib = pos ^ 1
            siblings.append(self.levels[lvl][sib])
            pos >>= 1
        return tuple(siblings)

    def update_leaf(self, idx: int, new_payload: bytes, new_salt: bytes) -> bytes:
        if not (0 <= idx < self.n):
            raise IndexError(idx)
        self.payloads[idx] = new_payload
        self.salts[idx] = new_salt
        h = hash_leaf(self.leaf_tag, idx, new_payload, new_salt)
        self.levels[0][idx] = h
        pos = idx
        for lvl in range(self.depth):
            parent_pos = pos >> 1
            left = self.levels[lvl][2 * parent_pos]
            right = self.levels[lvl][2 * parent_pos + 1]
            self.levels[lvl + 1][parent_pos] = hash_node(left, right)
            pos = parent_pos
        return self.root

    @staticmethod
    def compute_root_from_leaf(
        leaf_tag: bytes,
        idx: int,
        payload: bytes,
        salt: bytes,
        siblings: Sequence[bytes],
    ) -> bytes:
        h = hash_leaf(leaf_tag, idx, payload, salt)
        pos = idx
        for sib in siblings:
            if pos & 1:
                h = hash_node(sib, h)
            else:
                h = hash_node(h, sib)
            pos >>= 1
        return h

    @staticmethod
    def verify_proof(
        root: bytes,
        leaf_tag: bytes,
        idx: int,
        payload: bytes,
        salt: bytes,
        siblings: Sequence[bytes],
    ) -> bool:
        return SaltedMerkleTree.compute_root_from_leaf(leaf_tag, idx, payload, salt, siblings) == root

    @staticmethod
    def verify_and_apply_update(
        old_root: bytes,
        leaf_tag: bytes,
        idx: int,
        old_payload: bytes,
        old_salt: bytes,
        new_payload: bytes,
        new_salt: bytes,
        siblings: Sequence[bytes],
    ) -> Optional[bytes]:
        if not SaltedMerkleTree.verify_proof(old_root, leaf_tag, idx, old_payload, old_salt, siblings):
            return None
        return SaltedMerkleTree.compute_root_from_leaf(leaf_tag, idx, new_payload, new_salt, siblings)


@dataclass(frozen=True)
class CircuitTier:
    circuit_id: str
    b: int
    K_cov: int
    k_max: int


@dataclass(frozen=True)
class SignedSnapshot:
    scope_id: str
    ver: int
    ts: int
    R_cfg: bytes
    N_tier: int
    sig: bytes


@dataclass
class VerifierState:
    scope_id: str
    N_tier: int
    mode_policy: Literal["STRICT_CONTIGUOUS", "GAP_TOLERANT"]
    policy_hash: Optional[bytes] = None
    current_safe: bool = False
    contiguous_since: Optional[int] = None
    last_ver: Optional[int] = None
    R_cfg: Optional[bytes] = None
    R_aux: Optional[bytes] = None
    gaps: list[Tuple[int, int]] = field(default_factory=list)


@dataclass(frozen=True)
class LeakageRecord:
    """Explicit leakage record L(t) per Spec v2.1 §3.3 (including root equality & circuit tier)."""

    scope_id: str
    N_tier: int
    ver: int
    ts: int
    policy_hash_hex: str
    mode: Literal["FULL", "DELTA"]
    circuit_id: str
    b: int
    K_cov: int
    k_max: int
    verdict: Literal["ACCEPT", "REJECT"]
    reason: str
    cfg_root_eq_prev: Optional[bool]
    aux_root_eq_prev: Optional[bool]
