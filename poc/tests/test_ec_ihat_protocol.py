import pytest

import ec_ihat.protocol as protocol
from ec_ihat.ciphersuite import DeriveError
from ec_ihat.protocol import (
    Challenge,
    Commit,
    Endorsement,
    Finalize,
    Policy,
    Respond,
    Response,
    Row,
    Verify,
    VerifyError,
)

def _issue(ctx_iss=b"epoch-1", ctx_red=b"moderator-1"):
    skA, pkA = protocol.G.DeriveKeyPair(bytes(range(48)), b"anchor")
    anchor_state, commitment = Commit(ctx_iss)
    client_state, challenge = Challenge(pkA, ctx_iss, ctx_red, commitment)
    response = Respond(skA, anchor_state, challenge)
    endorsement = Finalize(pkA, client_state, response)
    return skA, pkA, endorsement


def test_honest_issuance_verifies():
    _, pkA, endorsement = _issue()
    assert Verify(pkA, endorsement, b"epoch-1", b"moderator-1")


def test_both_contexts_are_bound():
    _, pkA, endorsement = _issue()
    assert not Verify(pkA, endorsement, b"epoch-2", b"moderator-1")
    assert not Verify(pkA, endorsement, b"epoch-1", b"moderator-2")


def test_endorsement_tampering_fails():
    _, pkA, endorsement = _issue()
    changed = Endorsement(
        endorsement.c,
        endorsement.s + protocol.G.scalar(1),
        endorsement.y,
        endorsement.t,
        endorsement.nf,
    )
    assert not Verify(pkA, changed, b"epoch-1", b"moderator-1")


def test_finalize_rejects_false_response():
    skA, pkA = protocol.G.DeriveKeyPair(bytes(range(48)), b"anchor")
    anchor_state, commitment = Commit(b"epoch-1")
    client_state, challenge = Challenge(pkA, b"epoch-1", b"moderator", commitment)
    response = Respond(skA, anchor_state, challenge)
    false_response = Response(
        response.s, response.y + protocol.G.scalar(1), response.t
    )
    with pytest.raises(VerifyError):
        Finalize(pkA, client_state, false_response)


def test_respond_rejects_zero_challenge():
    skA, _ = protocol.G.DeriveKeyPair(bytes(range(48)), b"anchor")
    state, _ = Commit(b"epoch-1")
    with pytest.raises(VerifyError):
        Respond(skA, state, protocol.G.scalar(0))


CONTEXTS = (b"epoch-1", b"moderator-1", b"digest")


def _policy(size, index, pkA):
    G = protocol.G
    anchor_set = [G.ScalarMultGen(protocol.Scalar(1000 + i)) for i in range(size)]
    anchor_set[index] = pkA
    x, W = G.DeriveKeyPair(bytes(range(1, 49)), b"policy")
    policy = Policy(b"moderator", 7, 100, 200, W, anchor_set)
    return x, policy, protocol.CertifyAnchorSet(x, policy)


def _redeem(size=3, index=1):
    _, pkA, endorsement = _issue()
    x, policy, rows = _policy(size, index, pkA)
    protocol.VerifyPolicy(policy, rows)
    redemption = protocol.Redeem(policy, rows, index, endorsement, *CONTEXTS)
    return x, policy, rows, endorsement, redemption


@pytest.mark.parametrize(
    "size, index", [(1, 0), (2, 0), (3, 2), (5, 1), (5, 4), (8, 3)]
)
def test_redemption_end_to_end(size, index):
    x, policy, _, endorsement, redemption = _redeem(size, index)
    assert len(redemption.pok) == 5 * protocol.G.Ns
    assert protocol.VerifyRedemption(
        x, policy, redemption, *CONTEXTS
    ) == endorsement.nf


def test_redemption_does_not_reveal_the_stored_endorsement():
    _, _, _, endorsement, redemption = _redeem()
    assert redemption[1:6] == (
        endorsement.c,
        protocol.G.ScalarMultGen(endorsement.s)
        - (endorsement.c * endorsement.y) * _issue()[1],
        endorsement.y,
        endorsement.t,
        endorsement.nf,
    )


def test_redemptions_of_one_endorsement_use_fresh_randomness():
    _, pkA, endorsement = _issue()
    _, policy, rows = _policy(3, 1, pkA)
    first = protocol.Redeem(policy, rows, 1, endorsement, *CONTEXTS)
    second = protocol.Redeem(policy, rows, 1, endorsement, *CONTEXTS)
    assert first.K != second.K
    assert first.U != second.U
    assert first.pok != second.pok
    assert first[1:6] == second[1:6]


def _tampered_redemptions(x, policy, redemption):
    G = protocol.G
    one = protocol.Scalar(1)
    pok = redemption.pok
    others = list(policy.anchor_set)
    others[0] = G.ScalarMultGen(protocol.Scalar(77))
    yield "other policy key", x + one, policy, redemption, CONTEXTS
    yield "other anchor set", x, policy._replace(
        anchor_set=others), redemption, CONTEXTS
    if len(policy.anchor_set) > 1:
        yield "reordered anchor set", x, policy._replace(
            anchor_set=policy.anchor_set[::-1]), redemption, CONTEXTS
    for name, changed in [
        ("moderator_id", policy._replace(moderator_id=b"other")),
        ("epoch", policy._replace(epoch=policy.epoch + 1)),
        ("start", policy._replace(start=policy.start + 1)),
        ("end", policy._replace(end=policy.end + 1)),
    ]:
        yield name, x, changed, redemption, CONTEXTS
    yield "other ctx_iss", x, policy, redemption, (b"epoch-2",) + CONTEXTS[1:]
    yield "other ctx_red", x, policy, redemption, (
        CONTEXTS[0], b"moderator-2", CONTEXTS[2])
    yield "other challenge_digest", x, policy, redemption, CONTEXTS[:2] + (b"x",)
    for name, changed in [
        ("K", redemption._replace(K=redemption.K + G.Generator())),
        ("c", redemption._replace(c=redemption.c + one)),
        ("T", redemption._replace(T=redemption.T + G.Generator())),
        ("y", redemption._replace(y=redemption.y + one)),
        ("t", redemption._replace(t=redemption.t + one)),
        ("nf", redemption._replace(nf=bytes(32))),
        ("U", redemption._replace(U=redemption.U + G.Generator())),
        ("pok truncated", redemption._replace(pok=pok[:-1])),
        ("pok extended", redemption._replace(pok=pok + b"\0")),
        ("pok noncanonical", redemption._replace(pok=b"\xff" * len(pok))),
    ]:
        yield name, x, policy, changed, CONTEXTS
    for i in range(0, len(pok), G.Ns):
        flipped = pok[:i] + bytes([pok[i] ^ 1]) + pok[i + 1 :]
        yield f"pok scalar {i // G.Ns}", x, policy, redemption._replace(
            pok=flipped), CONTEXTS


@pytest.mark.parametrize("size, index", [(1, 0), (2, 1), (5, 3)])
def test_redemption_rejects_tampering(size, index):
    x, policy, _, _, redemption = _redeem(size, index)
    for name, key, changed, tampered, contexts in _tampered_redemptions(
        x, policy, redemption
    ):
        try:
            protocol.VerifyRedemption(key, changed, tampered, *contexts)
        except VerifyError:
            continue
        pytest.fail(f"accepted a tampered redemption: {name}")


def test_redemption_rejects_identity_and_zero_values():
    x, policy, _, _, redemption = _redeem()
    identity = protocol.G.Identity()
    zero = protocol.Scalar(0)
    for changed in [
        redemption._replace(K=identity),
        redemption._replace(T=identity),
        redemption._replace(U=identity),
        redemption._replace(c=zero),
        redemption._replace(y=zero),
        redemption._replace(nf=b"short"),
    ]:
        with pytest.raises(VerifyError):
            protocol.VerifyRedemption(x, policy, changed, *CONTEXTS)


def test_redemption_requires_a_certified_key():
    # A valid Endorsement under a key outside the policy cannot be shown
    # with another Anchor's row.
    G = protocol.G
    _, pkA, endorsement = _issue()
    x, policy, rows = _policy(3, 1, G.ScalarMultGen(protocol.Scalar(5)))
    forged = policy._replace(
        anchor_set=[policy.anchor_set[0], pkA, policy.anchor_set[2]]
    )
    redemption = protocol.Redeem(forged, rows, 1, endorsement, *CONTEXTS)
    for candidate in (policy, forged):
        with pytest.raises(VerifyError):
            protocol.VerifyRedemption(x, candidate, redemption, *CONTEXTS)


def test_show_proof_requires_the_endorsement_response(monkeypatch):
    # Redeem refuses an Endorsement that does not verify. A Client that
    # skips the check and shows a wrong s is rejected by the Moderator.
    x, policy, rows, endorsement, _ = _redeem()
    wrong = endorsement._replace(s=endorsement.s + protocol.Scalar(1))
    with pytest.raises(VerifyError):
        protocol.Redeem(policy, rows, 1, wrong, *CONTEXTS)
    monkeypatch.setattr(protocol, "Verify", lambda *args: True)
    redemption = protocol.Redeem(policy, rows, 1, wrong, *CONTEXTS)
    with pytest.raises(VerifyError):
        protocol.VerifyRedemption(x, policy, redemption, *CONTEXTS)


def test_redeem_rejects_bad_index_and_row_count():
    _, pkA, endorsement = _issue()
    _, policy, rows = _policy(2, 0, pkA)
    with pytest.raises(ValueError, match="index"):
        protocol.Redeem(policy, rows, len(rows), endorsement, *CONTEXTS)
    with pytest.raises(ValueError, match="row"):
        protocol.Redeem(policy, rows[:1], 0, endorsement, *CONTEXTS)
    with pytest.raises(VerifyError):
        protocol.Redeem(policy, rows, 1, endorsement, *CONTEXTS)


def test_policy_digest_binds_every_field():
    _, pkA, _ = _issue()
    _, policy, _ = _policy(3, 1, pkA)
    digests = {
        protocol.PolicyDigest(changed)
        for changed in [
            policy,
            policy._replace(moderator_id=b"other"),
            policy._replace(epoch=8),
            policy._replace(start=101),
            policy._replace(end=201),
            policy._replace(W=policy.W + protocol.B),
            policy._replace(anchor_set=policy.anchor_set[::-1]),
            policy._replace(anchor_set=policy.anchor_set[:2]),
        ]
    }
    assert len(digests) == 8
    assert all(len(digest) == 32 for digest in digests)


def test_policy_rejects_bad_anchor_sets():
    _, pkA, _ = _issue()
    x, policy, _ = _policy(2, 0, pkA)
    with pytest.raises(ValueError, match="Anchor Set"):
        protocol.PolicyDigest(policy._replace(anchor_set=[]))
    repeated = policy._replace(anchor_set=[pkA, pkA])
    with pytest.raises(VerifyError):
        protocol.PolicyParameters(repeated)
    with pytest.raises(ValueError, match="policy key"):
        protocol.CertifyAnchorSet(x + protocol.Scalar(1), policy)


def test_policy_bases_are_independent_of_the_generator():
    _, pkA, _ = _issue()
    _, policy, _ = _policy(2, 0, pkA)
    (policy_id, J, H_key) = protocol.PolicyParameters(policy)
    assert policy_id == protocol.PolicyDigest(policy)
    assert len({protocol.G.SerializeElement(P) for P in (protocol.B, J, H_key)}) == 3
    other = protocol.PolicyParameters(policy._replace(epoch=8))
    assert other[1] != J and other[2] != H_key


def test_row_credentials_satisfy_the_certificate_equation():
    _, pkA, _ = _issue()
    x, policy, rows = _policy(4, 2, pkA)
    (_, J, _) = protocol.PolicyParameters(policy)
    for pk, (A, e, pok) in zip(policy.anchor_set, rows, strict=True):
        assert (x + e) * A == J + pk
        assert len(pok) == 2 * protocol.G.Ns
    assert len({row.e for row in rows}) == len(rows)


def _tampered_rows(policy, rows):
    G = protocol.G
    one = protocol.Scalar(1)
    (A, e, pok) = rows[0]
    yield "row dropped", policy, rows[1:]
    yield "row added", policy, rows + [rows[0]]
    yield "rows swapped", policy, [rows[1], rows[0]] + rows[2:]
    yield "A", policy, [Row(A + G.Generator(), e, pok)] + rows[1:]
    yield "A identity", policy, [Row(G.Identity(), e, pok)] + rows[1:]
    yield "e", policy, [Row(A, e + one, pok)] + rows[1:]
    yield "pok", policy, [Row(A, e, pok[::-1])] + rows[1:]
    yield "pok truncated", policy, [Row(A, e, pok[:-1])] + rows[1:]
    yield "other W", policy._replace(W=policy.W + G.Generator()), rows
    yield "other epoch", policy._replace(epoch=policy.epoch + 1), rows


def test_verify_policy_rejects_tampering():
    _, pkA, _ = _issue()
    _, policy, rows = _policy(3, 1, pkA)
    protocol.VerifyPolicy(policy, rows)
    for name, changed, tampered in _tampered_rows(policy, rows):
        try:
            protocol.VerifyPolicy(changed, tampered)
        except VerifyError:
            continue
        pytest.fail(f"accepted a tampered policy: {name}")


def test_verify_policy_rejects_rows_under_different_keys():
    # A Moderator that certifies each Anchor under its own secret could
    # tell the rows apart at redemption; the row proofs rule this out.
    G = protocol.G
    _, pkA, _ = _issue()
    x, policy, rows = _policy(3, 1, pkA)
    (_, J, _) = protocol.PolicyParameters(policy)
    other = x + protocol.Scalar(1)
    e = rows[1].e
    A = G.ScalarInverse(other + e) * (J + pkA)
    tag = protocol.Tag(b"Row", [protocol.PolicyDigest(policy), b"\x00\x01"])
    relation = protocol.RowRelation(G, G.ScalarMultGen(other), J, pkA, A, e)
    rng = protocol.ScalarRng(G.Order(), protocol.random)
    marked = Row(A, e, protocol.ProveCompact(tag, relation, [other], rng))
    with pytest.raises(VerifyError):
        protocol.VerifyPolicy(policy, [rows[0], marked, rows[2]])


def test_verify_policy_rejects_repeated_exponents_and_accepts_zero():
    G = protocol.G
    _, pkA, _ = _issue()
    x, policy, rows = _policy(2, 0, pkA)
    (policy_id, J, _) = protocol.PolicyParameters(policy)

    def certify(i, e):
        A = G.ScalarInverse(x + e) * (J + policy.anchor_set[i])
        tag = protocol.Tag(b"Row", [policy_id, bytes([0, i])])
        relation = protocol.RowRelation(
            G, policy.W, J, policy.anchor_set[i], A, e
        )
        rng = protocol.ScalarRng(G.Order(), protocol.random)
        return Row(A, e, protocol.ProveCompact(tag, relation, [x], rng))

    with pytest.raises(VerifyError):
        protocol.VerifyPolicy(policy, [rows[0], certify(1, rows[0].e)])
    zero = [rows[0], certify(1, protocol.Scalar(0))]
    protocol.VerifyPolicy(policy, zero)


def test_redemption_is_bound_to_its_policy():
    # The same Anchor Set under another policy key or epoch is another policy.
    x, policy, _, endorsement, redemption = _redeem()
    later = policy._replace(epoch=policy.epoch + 1)
    rows = protocol.CertifyAnchorSet(x, later)
    protocol.VerifyPolicy(later, rows)
    with pytest.raises(VerifyError):
        protocol.VerifyRedemption(x, later, redemption, *CONTEXTS)
    fresh = protocol.Redeem(later, rows, 1, endorsement, *CONTEXTS)
    assert protocol.VerifyRedemption(x, later, fresh, *CONTEXTS) == endorsement.nf
    with pytest.raises(VerifyError):
        protocol.VerifyRedemption(x, policy, fresh, *CONTEXTS)


def test_receipt_is_not_issued_for_a_rejected_redemption():
    # IssueReceipt must not return x * U for a U of the caller's choice.
    x, policy, _, _, redemption = _redeem()
    chosen = redemption._replace(U=protocol.G.HashToGroup(b"chosen"))
    with pytest.raises(VerifyError):
        protocol.IssueReceipt(x, policy, chosen, *CONTEXTS)
    with pytest.raises(VerifyError):
        protocol.IssueReceipt(
            x, policy, redemption, CONTEXTS[0], CONTEXTS[1], b"other"
        )


def test_certification_rejects_repeated_exponents(monkeypatch):
    _, pkA, _ = _issue()
    x, policy, _ = _policy(2, 0, pkA)
    derive = protocol.G.DeriveScalars
    monkeypatch.setattr(
        protocol.G, "DeriveScalars",
        lambda rand, info, count: derive(rand, info, 1) * count,
    )
    with pytest.raises(DeriveError):
        protocol.CertifyAnchorSet(x, policy)


def test_receipt_allows_verification_without_the_policy_key():
    x, policy, _, _, redemption = _redeem()
    receipt = protocol.IssueReceipt(x, policy, redemption, *CONTEXTS)
    assert receipt.V == x * redemption.U
    assert protocol.VerifyReceipt(policy, redemption, receipt, *CONTEXTS)

    G = protocol.G
    assert not protocol.VerifyReceipt(
        policy, redemption, receipt._replace(V=receipt.V + G.Generator()),
        *CONTEXTS,
    )
    assert not protocol.VerifyReceipt(
        policy, redemption, receipt._replace(pok=receipt.pok[::-1]), *CONTEXTS
    )
    assert not protocol.VerifyReceipt(
        policy, redemption, receipt, CONTEXTS[0], CONTEXTS[1], b"other"
    )
    other = protocol.Redeem(
        policy, _redeem()[2], 1, _redeem()[3], *CONTEXTS
    )
    assert not protocol.VerifyReceipt(policy, other, receipt, *CONTEXTS)


def test_receipt_does_not_validate_a_show_under_a_false_key_image():
    # A receipt for V' != x * U would need a discrete-logarithm equality
    # proof for a false statement.
    x, policy, _, _, redemption = _redeem()
    G = protocol.G
    wrong = x + protocol.Scalar(1)
    V = wrong * redemption.U
    tag = protocol.ReceiptTag(
        protocol.PolicyDigest(policy), redemption, *CONTEXTS
    )
    rng = protocol.ScalarRng(G.Order(), protocol.random)
    pok = protocol.ProveCompact(
        tag, protocol.DleqRelation(G, policy.W, redemption.U, V), [wrong], rng
    )
    assert not protocol.VerifyReceipt(
        policy, redemption, protocol.Receipt(V, pok), *CONTEXTS
    )


def test_key_registration_proof():
    skA, pkA, _ = _issue()
    pok = protocol.ProveKey(skA, b"anchor.example challenge-1")
    assert len(pok) == 2 * protocol.G.Ns
    assert protocol.VerifyKey(pkA, b"anchor.example challenge-1", pok)
    assert not protocol.VerifyKey(pkA, b"anchor.example challenge-2", pok)
    assert not protocol.VerifyKey(pkA + protocol.B, b"anchor.example challenge-1", pok)
    assert not protocol.VerifyKey(protocol.G.Identity(), b"x", pok)
    assert not protocol.VerifyKey(pkA, b"anchor.example challenge-1", pok[:-1])


def test_tags_are_unambiguous():
    assert protocol.Tag(b"Show", [b"ab", b"c"]) != protocol.Tag(b"Show", [b"a", b"bc"])
    assert protocol.Tag(b"Row", []).endswith(b"-Row-CMPT-with-" + protocol.SIGMA_SUITE)
    assert protocol.Tag(b"Row", []).startswith(protocol.ctx_proto)


def test_verify_rejects_identity_public_key_and_bad_nullifier_length():
    _, pkA, endorsement = _issue()
    assert not Verify(protocol.G.Identity(), endorsement, b"epoch-1", b"moderator-1")
    malformed = Endorsement(*endorsement[:4], b"short")
    assert not Verify(pkA, malformed, b"epoch-1", b"moderator-1")


def test_message_rejects_bad_nullifier_length():
    with pytest.raises(ValueError):
        protocol.Message(b"short", b"moderator-1")
