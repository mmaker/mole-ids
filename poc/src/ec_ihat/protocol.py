"""EC-IHAT algorithms transcribed from draft-ladd-mole-ec-ihat.md."""

from __future__ import annotations

from typing import NamedTuple, Sequence

from .ciphersuite import DeriveError, Nh, expand_message_xmd
from .ciphersuite import P256Element as Element
from .ciphersuite import P256Group, P256Scalar as Scalar
from .common import CreateProtocolContext, I2OSP, U16Prefixed, random
from . import common
from .sigma import DleqRelation, Group, RowRelation, ShowRelation
from .sigma import ProveCompact, ScalarRng, VerifyCompact

Nn = 32
Nseed = common.Nseed
SIGMA_SUITE = b"sigma-proofs_Shake128_P256"
ctx_proto = CreateProtocolContext(b"P256-SHA256")
G = P256Group(ctx_proto)
B = G.Generator()
DL = Group(G).DL


class VerifyError(Exception):
    """A received value failed a verification check."""


class AnchorState(NamedTuple):
    a: Scalar
    y: Scalar
    t: Scalar


class Commitment(NamedTuple):
    A: Element
    C: Element


class ClientState(NamedTuple):
    nf: bytes
    ctx_iss: bytes
    commitment: Commitment
    r1: Scalar
    r2: Scalar
    gamma1: Scalar
    gamma2: Scalar
    challenge: Scalar
    c: Scalar


class Response(NamedTuple):
    s: Scalar
    y: Scalar
    t: Scalar


class Endorsement(NamedTuple):
    c: Scalar
    s: Scalar
    y: Scalar
    t: Scalar
    nf: bytes


class Policy(NamedTuple):
    moderator_id: bytes
    epoch: int
    start: int
    end: int
    W: Element
    anchor_set: Sequence[Element]


class Row(NamedTuple):
    A: Element
    e: Scalar
    pok: bytes


class Redemption(NamedTuple):
    K: Element
    c: Scalar
    T: Element
    y: Scalar
    t: Scalar
    nf: bytes
    U: Element
    pok: bytes


class Receipt(NamedTuple):
    V: Element
    pok: bytes


def CreateContextBase(ctx_iss: bytes) -> Element:
    context_base_input = U16Prefixed(ctx_iss) + b"ContextBase"
    return G.HashToGroup(context_base_input)


def Message(nf: bytes, ctx_red: bytes) -> bytes:
    if len(nf) != Nn:
        raise ValueError(f"nullifier must be exactly {Nn} bytes")
    return U16Prefixed(nf) + U16Prefixed(ctx_red)


def Commit(ctx_iss: bytes) -> tuple[AnchorState, Commitment]:
    Z = CreateContextBase(ctx_iss)

    rand = random(Nseed)
    (a, t, y) = G.DeriveScalars(rand, b"Commit", 3)

    A = G.ScalarMultGen(a)
    C = G.ScalarMultGen(t) + y * Z

    state = AnchorState(a, y, t)
    commitment = Commitment(A, C)
    return (state, commitment)


def Challenge(
    pkA: Element,
    ctx_iss: bytes,
    ctx_red: bytes,
    commitment: Commitment,
) -> tuple[ClientState, Scalar]:
    if pkA.isIdentity():
        raise VerifyError

    (A, C) = commitment

    rand = random(Nn + Nseed)
    nf = rand[:Nn]
    (r1, r2, gamma1, gamma2) = G.DeriveScalars(
        rand[Nn:], b"Challenge", 4
    )

    m = Message(nf, ctx_red)
    gamma = gamma1 * G.ScalarInverse(gamma2)

    blinded_A = G.ScalarMultGen(r1) + gamma * A
    blinded_C = gamma1 * C + G.ScalarMultGen(r2)
    blinded_commitment = Commitment(blinded_A, blinded_C)

    c = ComputeChallenge(ctx_iss, blinded_commitment, m)
    if c.isZero():
        raise VerifyError

    challenge = c * gamma2
    state = ClientState(
        nf,
        ctx_iss,
        commitment,
        r1,
        r2,
        gamma1,
        gamma2,
        challenge,
        c,
    )
    return (state, challenge)


def ComputeChallenge(ctx_iss: bytes, commitment: Commitment, m: bytes) -> Scalar:
    (A, C) = commitment

    Am = G.SerializeElement(A)
    Cm = G.SerializeElement(C)

    challenge_transcript = (
        U16Prefixed(ctx_iss)
        + U16Prefixed(Am)
        + U16Prefixed(Cm)
        + U16Prefixed(m)
        + b"Challenge"
    )

    c = G.HashToScalar(challenge_transcript)

    return c


def Respond(skA: Scalar, state: AnchorState, challenge: Scalar) -> Response:
    (a, y, t) = state

    if challenge.isZero():
        raise VerifyError

    s = a + challenge * y * skA
    response = Response(s, y, t)

    return response


def Finalize(pkA: Element, state: ClientState, response: Response) -> Endorsement:
    if pkA.isIdentity():
        raise VerifyError

    (nf, ctx_iss, (A, C), r1, r2, gamma1, gamma2, challenge, c) = state
    (s, y, t) = response

    Z = CreateContextBase(ctx_iss)

    if y.isZero():
        raise VerifyError
    if C != G.ScalarMultGen(t) + y * Z:
        raise VerifyError
    if G.ScalarMultGen(s) != A + (challenge * y) * pkA:
        raise VerifyError

    gamma = gamma1 * G.ScalarInverse(gamma2)

    s_final = gamma * s + r1
    y_final = gamma1 * y
    t_final = gamma1 * t + r2

    return Endorsement(c, s_final, y_final, t_final, nf)


def Verify(
    pkA: Element,
    endorsement: Endorsement,
    ctx_iss: bytes,
    ctx_red: bytes,
) -> bool:
    if pkA.isIdentity():
        return False

    (c, s, y, t, nf) = endorsement

    if len(nf) != Nn or c.isZero() or y.isZero():
        return False

    Z = CreateContextBase(ctx_iss)
    m = Message(nf, ctx_red)

    C = G.ScalarMultGen(t) + y * Z
    A = G.ScalarMultGen(s) - (c * y) * pkA
    if A.isIdentity() or C.isIdentity():
        return False
    commitment = Commitment(A, C)

    return c == ComputeChallenge(ctx_iss, commitment, m)


def Tag(label: bytes, bindings: Sequence[bytes]) -> bytes:
    tag = ctx_proto + b"-" + label + b"-CMPT-with-" + SIGMA_SUITE
    for binding in bindings:
        tag += U16Prefixed(binding)
    return tag


def ProveKey(skA: Scalar, registration: bytes) -> bytes:
    pkA = G.ScalarMultGen(skA)
    tag = Tag(b"Key", [registration])
    rng = ScalarRng(G.Order(), random)
    return ProveCompact(tag, DL(pkA), [skA], rng)


def VerifyKey(pkA: Element, registration: bytes, pok: bytes) -> bool:
    if pkA.isIdentity():
        return False
    tag = Tag(b"Key", [registration])
    return VerifyCompact(tag, DL(pkA), pok)


def PolicyDigest(policy: Policy) -> bytes:
    (moderator_id, epoch, start, end, W, anchor_set) = policy
    n = len(anchor_set)
    if not 1 <= n < 2**16:
        raise ValueError("Anchor Set must contain 1 to 65535 keys")

    anchor_set_enc = b""
    for i in range(n):
        anchor_set_enc += G.SerializeElement(anchor_set[i])

    policy_input = (
        U16Prefixed(moderator_id)
        + I2OSP(epoch, 8)
        + I2OSP(start, 8)
        + I2OSP(end, 8)
        + G.SerializeElement(W)
        + I2OSP(n, 2)
        + anchor_set_enc
    )
    return expand_message_xmd(
        policy_input, b"PolicyDigest-" + ctx_proto, Nh
    )


def PolicyParameters(policy: Policy) -> tuple[bytes, Element, Element]:
    policy_id = PolicyDigest(policy)
    J = G.HashToGroup(U16Prefixed(policy_id) + b"PolicyOffset")
    H_key = G.HashToGroup(U16Prefixed(policy_id) + b"KeyBlinder")

    if J.isIdentity() or H_key.isIdentity():
        raise VerifyError
    for (X, Y) in [(B, J), (B, H_key), (J, H_key)]:
        if (X - Y).isIdentity() or (X + Y).isIdentity():
            raise VerifyError

    seen = set()
    for pkA in policy.anchor_set:
        pkA_enc = G.SerializeElement(pkA)
        if (J + pkA).isIdentity() or pkA_enc in seen:
            raise VerifyError
        seen.add(pkA_enc)

    return (policy_id, J, H_key)


def CertifyAnchorSet(x: Scalar, policy: Policy) -> list[Row]:
    if x.isZero() or G.ScalarMultGen(x) != policy.W:
        raise ValueError("policy key does not match the policy")
    (policy_id, J, _) = PolicyParameters(policy)
    n = len(policy.anchor_set)

    rand = random(Nseed)
    exponents = G.DeriveScalars(rand, b"CertifyAnchorSet", n)
    if len(set(exponents)) != n:
        raise DeriveError

    rng = ScalarRng(G.Order(), random)
    rows = []
    for i in range(n):
        e = exponents[i]
        if (x + e).isZero():
            raise DeriveError
        pkA = policy.anchor_set[i]
        A = G.ScalarInverse(x + e) * (J + pkA)
        tag = Tag(b"Row", [policy_id, I2OSP(i, 2)])
        relation = RowRelation(G, policy.W, J, pkA, A, e)
        pok = ProveCompact(tag, relation, [x], rng)
        rows.append(Row(A, e, pok))
    return rows


def VerifyPolicy(policy: Policy, rows: Sequence[Row]) -> None:
    (policy_id, J, _) = PolicyParameters(policy)
    n = len(policy.anchor_set)
    if len(rows) != n:
        raise VerifyError

    seen = set()
    for i in range(n):
        (A, e, pok) = rows[i]
        pkA = policy.anchor_set[i]
        if A.isIdentity() or e in seen:
            raise VerifyError
        seen.add(e)
        tag = Tag(b"Row", [policy_id, I2OSP(i, 2)])
        if not VerifyCompact(
            tag, RowRelation(G, policy.W, J, pkA, A, e), pok
        ):
            raise VerifyError


def ShowTag(
    policy_id: bytes,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
    c: Scalar,
    T: Element,
    y: Scalar,
    t: Scalar,
    nf: bytes,
) -> bytes:
    token_stub = (
        G.SerializeScalar(c)
        + G.SerializeElement(T)
        + G.SerializeScalar(y)
        + G.SerializeScalar(t)
        + nf
    )
    return Tag(
        b"Show",
        [policy_id, ctx_iss, ctx_red, challenge_digest, token_stub],
    )


def Redeem(
    policy: Policy,
    rows: Sequence[Row],
    index: int,
    endorsement: Endorsement,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> Redemption:
    (c, s, y, t, nf) = endorsement
    (policy_id, J, H_key) = PolicyParameters(policy)
    if len(rows) != len(policy.anchor_set):
        raise ValueError("policy must have one row per Anchor")
    if not 0 <= index < len(rows):
        raise ValueError("index is outside the Anchor Set")

    pkA = policy.anchor_set[index]
    (A, e, _) = rows[index]
    if not Verify(pkA, endorsement, ctx_iss, ctx_red):
        raise VerifyError

    rand = random(Nseed)
    (delta, r) = G.DeriveScalars(rand, b"Redeem", 2)

    K = pkA + delta * H_key
    if K.isIdentity():
        raise DeriveError
    U = r * A
    V = r * (J + pkA - e * A)
    T = G.ScalarMultGen(s) - (c * y) * pkA

    relation = ShowRelation(G, J, K, V, U, H_key, T, c * y)
    tag = ShowTag(
        policy_id, ctx_iss, ctx_red, challenge_digest, c, T, y, t, nf
    )
    rng = ScalarRng(G.Order(), random)
    pok = ProveCompact(tag, relation, [r, e, r * delta, r * s], rng)

    return Redemption(K, c, T, y, t, nf, U, pok)


def VerifyShow(
    policy: Policy,
    V: Element,
    redemption: Redemption,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> bool:
    (K, c, T, y, t, nf, U, pok) = redemption

    if len(nf) != Nn or c.isZero() or y.isZero():
        return False
    if K.isIdentity() or T.isIdentity() or U.isIdentity():
        return False
    if V.isIdentity():
        return False

    Z = CreateContextBase(ctx_iss)
    m = Message(nf, ctx_red)

    C = G.ScalarMultGen(t) + y * Z
    if C.isIdentity():
        return False
    if c != ComputeChallenge(ctx_iss, Commitment(T, C), m):
        return False

    (policy_id, J, H_key) = PolicyParameters(policy)
    relation = ShowRelation(G, J, K, V, U, H_key, T, c * y)
    tag = ShowTag(
        policy_id, ctx_iss, ctx_red, challenge_digest, c, T, y, t, nf
    )
    return VerifyCompact(tag, relation, pok)


def VerifyRedemption(
    x: Scalar,
    policy: Policy,
    redemption: Redemption,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> bytes:
    V = x * redemption.U

    if not VerifyShow(
        policy, V, redemption, ctx_iss, ctx_red, challenge_digest
    ):
        raise VerifyError

    return redemption.nf


def ReceiptTag(
    policy_id: bytes,
    redemption: Redemption,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> bytes:
    (K, c, T, y, t, nf, U, pok) = redemption
    body = (
        G.SerializeElement(K)
        + G.SerializeScalar(c)
        + G.SerializeElement(T)
        + G.SerializeScalar(y)
        + G.SerializeScalar(t)
        + nf
        + G.SerializeElement(U)
        + pok
    )
    return Tag(
        b"Receipt",
        [policy_id, ctx_iss, ctx_red, challenge_digest, body],
    )


def IssueReceipt(
    x: Scalar,
    policy: Policy,
    redemption: Redemption,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> Receipt:
    U = redemption.U
    V = x * U

    if not VerifyShow(
        policy, V, redemption, ctx_iss, ctx_red, challenge_digest
    ):
        raise VerifyError

    policy_id = PolicyDigest(policy)
    tag = ReceiptTag(
        policy_id, redemption, ctx_iss, ctx_red, challenge_digest
    )
    rng = ScalarRng(G.Order(), random)
    pok = ProveCompact(tag, DleqRelation(G, policy.W, U, V), [x], rng)

    return Receipt(V, pok)


def VerifyReceipt(
    policy: Policy,
    redemption: Redemption,
    receipt: Receipt,
    ctx_iss: bytes,
    ctx_red: bytes,
    challenge_digest: bytes,
) -> bool:
    (V, pok) = receipt

    if not VerifyShow(
        policy, V, redemption, ctx_iss, ctx_red, challenge_digest
    ):
        return False

    policy_id = PolicyDigest(policy)
    tag = ReceiptTag(
        policy_id, redemption, ctx_iss, ctx_red, challenge_digest
    )
    return VerifyCompact(
        tag, DleqRelation(G, policy.W, redemption.U, V), pok
    )
