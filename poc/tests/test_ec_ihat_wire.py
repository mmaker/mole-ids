import pytest

import ec_ihat.protocol as protocol
from ec_ihat import wire
from ec_ihat.ciphersuite import DeserializeError, ORDER

G = protocol.G


def _issue_over_the_wire():
    skA, pkA = G.DeriveKeyPair(bytes(range(48)), b"anchor")
    anchor_state, commitment = protocol.Commit(b"epoch-1")
    commit_message = wire.EncodeCommitMessage(commitment)
    assert wire.DecodeCommitMessage(commit_message) == commitment

    client_state, challenge = protocol.Challenge(
        pkA, b"epoch-1", b"moderator-1", commitment
    )
    challenge_message = wire.EncodeChallengeMessage(challenge)
    assert wire.DecodeChallengeMessage(challenge_message) == challenge

    response = protocol.Respond(skA, anchor_state, challenge)
    response_message = wire.EncodeResponseMessage(response)
    response = wire.DecodeResponseMessage(response_message)

    endorsement = protocol.Finalize(pkA, client_state, response)
    encoded = wire.EncodeEndorsement(endorsement)
    assert wire.DecodeEndorsement(encoded) == endorsement
    messages = [commit_message, challenge_message, response_message, encoded]
    return pkA, endorsement, messages


def _redemption(size):
    pkA, endorsement, _ = _issue_over_the_wire()
    anchor_set = [G.ScalarMultGen(protocol.Scalar(100 + i)) for i in range(size)]
    anchor_set[-1] = pkA
    x, W = G.DeriveKeyPair(bytes(range(1, 49)), b"policy")
    policy = protocol.Policy(b"moderator", 7, 100, 200, W, anchor_set)
    rows = protocol.CertifyAnchorSet(x, policy)
    redemption = protocol.Redeem(
        policy, rows, size - 1, endorsement, b"epoch-1", b"moderator-1", b"d"
    )
    return x, policy, rows, redemption


def test_message_sizes():
    _, _, messages = _issue_over_the_wire()
    assert [len(m) for m in messages] == [
        2 * G.Ne,
        G.Ns,
        3 * G.Ns,
        4 * G.Ns + protocol.Nn,
    ]


@pytest.mark.parametrize("size", [1, 2, 5])
def test_redemption_round_trip(size):
    x, policy, rows, redemption = _redemption(size)

    encoded = wire.EncodePolicy(policy)
    assert len(encoded) == 1 + 9 + 3 * 8 + G.Ne + len(
        wire.EncodeLength(size * G.Ne)
    ) + size * G.Ne
    decoded_policy = wire.DecodePolicy(encoded)
    assert decoded_policy == policy

    decoded_rows = []
    for row in rows:
        encoded = wire.EncodeRow(row)
        assert len(encoded) == G.Ne + 3 * G.Ns == 129
        decoded_rows.append(wire.DecodeRow(encoded))
    assert decoded_rows == rows
    protocol.VerifyPolicy(decoded_policy, decoded_rows)

    encoded = wire.EncodeRedemption(redemption)
    assert len(encoded) == 3 * G.Ne + 8 * G.Ns + protocol.Nn == 387
    decoded = wire.DecodeRedemption(encoded)
    assert decoded == redemption
    assert protocol.VerifyRedemption(
        x, decoded_policy, decoded, b"epoch-1", b"moderator-1", b"d"
    ) == redemption.nf

    receipt = protocol.IssueReceipt(
        x, policy, redemption, b"epoch-1", b"moderator-1", b"d"
    )
    encoded = wire.EncodeReceipt(receipt)
    assert len(encoded) == G.Ne + 2 * G.Ns
    assert wire.DecodeReceipt(encoded) == receipt


def test_policy_decoding_rejects_bad_anchor_sets():
    _, policy, _, _ = _redemption(2)
    encoded = wire.EncodePolicy(policy)
    header = len(wire.EncodeLength(2 * G.Ne))
    prefix = encoded[: -(header + 2 * G.Ne)]
    for keys in (b"", encoded[-2 * G.Ne : -1]):
        with pytest.raises(DeserializeError, match="Anchor Set"):
            wire.DecodePolicy(prefix + wire.EncodeLength(len(keys)) + keys)
    with pytest.raises(DeserializeError):
        wire.DecodePolicy(prefix + wire.EncodeLength(G.Ne) + bytes(G.Ne))


def test_truncated_and_padded_messages_are_rejected():
    _, _, messages = _issue_over_the_wire()
    x, policy, rows, redemption = _redemption(3)
    receipt = protocol.IssueReceipt(
        x, policy, redemption, b"epoch-1", b"moderator-1", b"d"
    )
    decoders = [
        wire.DecodeCommitMessage,
        wire.DecodeChallengeMessage,
        wire.DecodeResponseMessage,
        wire.DecodeEndorsement,
        wire.DecodePolicy,
        wire.DecodeRow,
        wire.DecodeRedemption,
        wire.DecodeReceipt,
    ]
    messages += [
        wire.EncodePolicy(policy),
        wire.EncodeRow(rows[0]),
        wire.EncodeRedemption(redemption),
        wire.EncodeReceipt(receipt),
    ]
    for decode, message in zip(decoders, messages, strict=True):
        decode(message)
        for end in range(len(message)):
            with pytest.raises(DeserializeError):
                decode(message[:end])
        with pytest.raises(DeserializeError, match="trailing"):
            decode(message + b"\0")


def test_invalid_elements_and_scalars_are_rejected():
    _, _, messages = _issue_over_the_wire()
    commit_message, _, response_message, _ = messages
    for element in (bytes(G.Ne), b"\x02" + b"\xff" * 32):
        bad = element + commit_message[G.Ne :]
        with pytest.raises(DeserializeError):
            wire.DecodeCommitMessage(bad)
    bad = ORDER.to_bytes(G.Ns, "big") + response_message[G.Ns :]
    with pytest.raises(DeserializeError):
        wire.DecodeResponseMessage(bad)


@pytest.mark.parametrize(
    "value, encoded",
    [
        (0, "00"),
        (63, "3f"),
        (64, "4040"),
        (16383, "7fff"),
        (16384, "80004000"),
        (2**30 - 1, "bfffffff"),
        (2**30, "c000000040000000"),
        (2**62 - 1, "ffffffffffffffff"),
    ],
)
def test_variable_length_integers(value, encoded):
    assert wire.EncodeLength(value).hex() == encoded
    reader = wire.Reader(bytes.fromhex(encoded))
    assert reader.length() == value
    reader.finish()


def test_variable_length_integers_must_be_minimal():
    for encoded in ("4000", "403f", "80003fff", "c00000003fffffff"):
        with pytest.raises(DeserializeError, match="non-minimal"):
            wire.Reader(bytes.fromhex(encoded)).length()
    with pytest.raises(ValueError):
        wire.EncodeLength(2**62)
