"""Native arithmetic and scalar RNG for the installed Sigma PoC."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sigma_protocols_poc import sigma_protocols

from .ciphersuite import P256Element as Element, P256Group


class Group:
    """Native arithmetic used by the stacked Sigma branches."""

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


def BranchRelation(group: P256Group, Y: Element) -> Any:
    """Relation Y = delta * G, with one secret scalar delta."""
    return sigma_protocols.LinearRelation(
        Group(group), [Y],
        [sigma_protocols.Equation([(2, 1)], [(0, 1, 1)])],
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
