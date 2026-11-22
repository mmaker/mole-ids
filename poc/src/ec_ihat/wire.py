"""The message encodings of the draft.

Decode received messages before passing them to the protocol algorithms:
these routines check lengths and canonical encodings; the algorithms check
the signatures and proofs.
"""

from .ciphersuite import DeserializeError
from .ciphersuite import P256Element as Element
from .ciphersuite import P256Scalar as Scalar
from .common import I2OSP
from .protocol import (
    Commitment,
    Endorsement,
    G,
    Nn,
    Policy,
    Receipt,
    Redemption,
    Response,
    Row,
)


def EncodeLength(value: int) -> bytes:
    """The minimum-size variable-length integer of HTTP-TRANSPORT."""
    for size, prefix in ((1, 0x00), (2, 0x40), (4, 0x80), (8, 0xC0)):
        if 0 <= value < 1 << (8 * size - 2):
            encoded = I2OSP(value, size)
            return bytes([encoded[0] | prefix]) + encoded[1:]
    raise ValueError("length does not fit a variable-length integer")


def _vector(value: bytes) -> bytes:
    return EncodeLength(len(value)) + value


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def take(self, length: int) -> bytes:
        if self.offset + length > len(self.data):
            raise DeserializeError("truncated EC-IHAT message")
        result = self.data[self.offset : self.offset + length]
        self.offset += length
        return result

    def length(self) -> int:
        first = self.take(1)[0]
        size = 1 << (first >> 6)
        value = int.from_bytes(
            bytes([first & 0x3F]) + self.take(size - 1), "big"
        )
        if size > 1 and value < 1 << (8 * (size // 2) - 2):
            raise DeserializeError("non-minimal variable-length integer")
        return value

    def vector(self) -> bytes:
        return self.take(self.length())

    def element(self) -> Element:
        return G.DeserializeElement(self.take(G.Ne))

    def scalar(self) -> Scalar:
        return G.DeserializeScalar(self.take(G.Ns))

    def endorsement(self) -> Endorsement:
        c = self.scalar()
        s = self.scalar()
        y = self.scalar()
        t = self.scalar()
        return Endorsement(c, s, y, t, self.take(Nn))

    def finish(self) -> None:
        if self.offset != len(self.data):
            raise DeserializeError("trailing bytes in EC-IHAT message")


def EncodeCommitMessage(commitment: Commitment) -> bytes:
    return G.SerializeElement(commitment.A) + G.SerializeElement(commitment.C)


def DecodeCommitMessage(data: bytes) -> Commitment:
    reader = Reader(data)
    A = reader.element()
    C = reader.element()
    reader.finish()
    return Commitment(A, C)


def EncodeChallengeMessage(challenge: Scalar) -> bytes:
    return G.SerializeScalar(challenge)


def DecodeChallengeMessage(data: bytes) -> Scalar:
    reader = Reader(data)
    challenge = reader.scalar()
    reader.finish()
    return challenge


def EncodeResponseMessage(response: Response) -> bytes:
    return (
        G.SerializeScalar(response.s)
        + G.SerializeScalar(response.y)
        + G.SerializeScalar(response.t)
    )


def DecodeResponseMessage(data: bytes) -> Response:
    reader = Reader(data)
    s = reader.scalar()
    y = reader.scalar()
    t = reader.scalar()
    reader.finish()
    return Response(s, y, t)


def EncodeEndorsement(endorsement: Endorsement) -> bytes:
    if len(endorsement.nf) != Nn:
        raise ValueError(f"nullifier must be exactly {Nn} bytes")
    return (
        G.SerializeScalar(endorsement.c)
        + G.SerializeScalar(endorsement.s)
        + G.SerializeScalar(endorsement.y)
        + G.SerializeScalar(endorsement.t)
        + endorsement.nf
    )


def DecodeEndorsement(data: bytes) -> Endorsement:
    reader = Reader(data)
    endorsement = reader.endorsement()
    reader.finish()
    return endorsement


def EncodePolicy(policy: Policy) -> bytes:
    return (
        _vector(policy.moderator_id)
        + I2OSP(policy.epoch, 8)
        + I2OSP(policy.start, 8)
        + I2OSP(policy.end, 8)
        + G.SerializeElement(policy.W)
        + _vector(b"".join(G.SerializeElement(P) for P in policy.anchor_set))
    )


def DecodePolicy(data: bytes) -> Policy:
    reader = Reader(data)
    moderator_id = reader.vector()
    epoch = int.from_bytes(reader.take(8), "big")
    start = int.from_bytes(reader.take(8), "big")
    end = int.from_bytes(reader.take(8), "big")
    W = reader.element()
    keys = reader.vector()
    reader.finish()

    if len(moderator_id) >= 2**16:
        raise DeserializeError("moderator_id is too long")
    n, remainder = divmod(len(keys), G.Ne)
    if remainder != 0 or not 1 <= n < 2**16:
        raise DeserializeError("Anchor Set must contain 1 to 65535 keys")
    keys_reader = Reader(keys)
    return Policy(
        moderator_id,
        epoch,
        start,
        end,
        W,
        [keys_reader.element() for _ in range(n)],
    )


def EncodeRow(row: Row) -> bytes:
    if len(row.pok) != 2 * G.Ns:
        raise ValueError("row proof has the wrong length")
    return G.SerializeElement(row.A) + G.SerializeScalar(row.e) + row.pok


def DecodeRow(data: bytes) -> Row:
    reader = Reader(data)
    A = reader.element()
    e = reader.scalar()
    pok = reader.take(2 * G.Ns)
    reader.finish()
    return Row(A, e, pok)


def EncodeRedemption(redemption: Redemption) -> bytes:
    if len(redemption.nf) != Nn:
        raise ValueError(f"nullifier must be exactly {Nn} bytes")
    if len(redemption.pok) != 5 * G.Ns:
        raise ValueError("redemption proof has the wrong length")
    return (
        G.SerializeElement(redemption.K)
        + G.SerializeScalar(redemption.c)
        + G.SerializeElement(redemption.T)
        + G.SerializeScalar(redemption.y)
        + G.SerializeScalar(redemption.t)
        + redemption.nf
        + G.SerializeElement(redemption.U)
        + redemption.pok
    )


def DecodeRedemption(data: bytes) -> Redemption:
    reader = Reader(data)
    K = reader.element()
    c = reader.scalar()
    T = reader.element()
    y = reader.scalar()
    t = reader.scalar()
    nf = reader.take(Nn)
    U = reader.element()
    pok = reader.take(5 * G.Ns)
    reader.finish()
    return Redemption(K, c, T, y, t, nf, U, pok)


def EncodeReceipt(receipt: Receipt) -> bytes:
    if len(receipt.pok) != 2 * G.Ns:
        raise ValueError("receipt proof has the wrong length")
    return G.SerializeElement(receipt.V) + receipt.pok


def DecodeReceipt(data: bytes) -> Receipt:
    reader = Reader(data)
    V = reader.element()
    pok = reader.take(2 * G.Ns)
    reader.finish()
    return Receipt(V, pok)
