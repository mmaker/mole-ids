"""Native arithmetic, relations, and scalar RNG for the installed Sigma PoC."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from sigma_protocols_poc import groups, sigma_protocols

from .ciphersuite import P256Element as Element, P256Group
from .ciphersuite import P256Scalar as Scalar


class Group(groups.PrimeOrderGroup):  # type: ignore[misc]
    """Upstream's group interface over the EC-IHAT group.

    The arithmetic is native. Scalars and sequences use upstream's codecs;
    the identity, which a proof commitment may be, is `Ne` zero bytes.
    """

    name = "P256"
    Ne = 33
    Ns = 32

    def __init__(self, group: P256Group) -> None:
        self.G = group
        self.order = group.Order()

    def scalar(self, value: int) -> int:
        if not 0 <= value < self.order:
            raise ValueError("scalar not in canonical range [0, p)")
        return value

    def generator(self) -> Element:
        return self.G.Generator()

    def identity(self) -> Element:
        return self.G.Identity()

    def element(self, point: Element) -> Element:
        return point

    def add(self, left: Element, right: Element) -> Element:
        return left + right

    def neg(self, point: Element) -> Element:
        return self.G.Identity() - point

    def mul(self, scalar: int, point: Element) -> Element:
        return self.G.scalar(scalar % self.order) * point

    def serialize_element(self, point: Element) -> bytes:
        if point.isIdentity():
            return bytes(self.Ne)
        return self.G.SerializeElement(point)

    def DL(self, Y: Element) -> Any:
        """Instantiate Y = delta * G in this group."""
        return sigma_protocols.LinearRelation(
            self, [Y],
            [sigma_protocols.Equation([(2, 1)], [(0, 1, 1)])],
        )


def DleqRelation(
    group: P256Group, W: Element, A: Element, V: Element
) -> Any:
    """Relation W = x * G and V = x * A, with one secret scalar x."""
    return sigma_protocols.LinearRelation(
        Group(group), [W, A, V],
        [
            sigma_protocols.Equation([(2, 1)], [(0, 1, 1)]),
            sigma_protocols.Equation([(4, 1)], [(0, 3, 1)]),
        ],
    )


def RowRelation(
    group: P256Group,
    W: Element,
    J: Element,
    P: Element,
    A: Element,
    e: Scalar,
) -> Any:
    """Relation W = x * G and J + P - e * A = x * A, with secret scalar x."""
    order = group.Order()
    return sigma_protocols.LinearRelation(
        Group(group), [W, J, P, A],
        [
            sigma_protocols.Equation([(2, 1)], [(0, 1, 1)]),
            sigma_protocols.Equation(
                [(3, 1), (4, 1), (5, (-int(e)) % order)], [(0, 5, 1)]
            ),
        ],
    )


def ShowRelation(
    group: P256Group,
    J: Element,
    K: Element,
    V: Element,
    U: Element,
    H_key: Element,
    T: Element,
    cy: Scalar,
) -> Any:
    """Relation CredentialShow, with secret scalars r, e, rd, rs:

        V = r * (J + K) - rd * H_key - e * U
        r * (T + cy * K) = rs * G + cy * rd * H_key
    """
    order = group.Order()
    minus = order - 1
    return sigma_protocols.LinearRelation(
        Group(group), [J, K, V, U, H_key, T],
        [
            sigma_protocols.Equation(
                [(4, 1)],
                [(0, 2, 1), (0, 3, 1), (2, 6, minus), (1, 5, minus)],
            ),
            sigma_protocols.Equation(
                [],
                [
                    (0, 7, minus),
                    (0, 3, (-int(cy)) % order),
                    (3, 1, 1),
                    (2, 6, int(cy)),
                ],
            ),
        ],
    )


class ScalarRng:
    """Sample independent field scalars from a cryptographic byte source."""

    def __init__(self, order: int, random_bytes: Callable[[int], bytes]) -> None:
        self.order = order
        self.size = (order.bit_length() + 7) // 8
        self.random_bytes = random_bytes

    def random_scalar(self) -> int:
        while True:
            value = int.from_bytes(self.random_bytes(self.size), "big")
            if value < self.order:
                return value


def ProveCompact(
    tag: bytes, relation: Any, witness: Sequence[Scalar], rng: ScalarRng
) -> bytes:
    """Upstream `prove_compact`; the witness is given as EC-IHAT scalars."""
    return bytes(
        sigma_protocols.prove_compact(
            tag, relation, [int(w) for w in witness], rng
        )
    )


def VerifyCompact(tag: bytes, relation: Any, proof: bytes) -> bool:
    """Upstream `verify_compact`; every rejection is `False`."""
    try:
        return bool(sigma_protocols.verify_compact(tag, relation, proof))
    except (sigma_protocols.SigmaError, groups.DeserializeError, ValueError):
        return False
