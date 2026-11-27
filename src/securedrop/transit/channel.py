"""Stage 2: a mini-TLS secure channel (encryption in transit).

How two computers that have never met agree on a secret key over a network
anyone can watch:

  1. Key exchange (X25519): each side makes a throwaway key pair and sends the
     PUBLIC half. Combining your private key with their public key gives both
     sides the SAME shared secret, but an eavesdropper who only saw the two
     public keys can't compute it.
  2. Authentication (Ed25519): the server also has a long-term identity key and
     signs the handshake. The client checks the signature against the server key
     it saved the first time ("pinning", like SSH). This stops a man-in-the-middle
     from pretending to be the server.
  3. Key derivation (HKDF): the shared secret becomes two AES keys, one per
     direction (client->server and server->client).
  4. Messages (AES-256-GCM): every message is encrypted and authenticated, and
     carries a sequence number so old messages can't be replayed.

This module is pure crypto: no networking. The server and client both use it.
"""

import json
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..core import crypto_core as cc
from ..core.tracer import Tracer, preview

PROTOCOL = b"securedrop-v1"
RANDOM_LEN = 32
SESSION_ID_LEN = 16
PUB_LEN = 32
SEQ = struct.Struct(">Q")  # 8-byte sequence number


class ChannelError(Exception):
    """Handshake or message failed: bad signature, tampering, replay, etc."""


# ---------- server identity ----------

def fingerprint(identity_pub: bytes) -> str:
    """Short human-readable ID of a server identity key (compare it out loud)."""
    h = hashes.Hash(hashes.SHA256())
    h.update(identity_pub)
    d = h.finalize()[:16].hex()
    return ":".join(d[i:i + 4] for i in range(0, len(d), 4))


def raw_pub(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_or_create_identity(path) -> Ed25519PrivateKey:
    """Server's long-term signing key, created on first run and kept on disk."""
    path = Path(path)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ChannelError(f"{path} is not an Ed25519 key.")
        return key
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner-only
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


# ---------- handshake ----------

def _transcript(client_pub, client_random, server_pub, server_random, session_id) -> bytes:
    """Everything both sides saw in the handshake; this is what gets signed."""
    return PROTOCOL + client_pub + client_random + server_pub + server_random + session_id


def _derive_keys(shared: bytes, client_random: bytes, server_random: bytes,
                 client_pub: bytes, server_pub: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * cc.KEY_LEN,
        salt=client_random + server_random,
        info=PROTOCOL + b" session keys" + client_pub + server_pub,
    ).derive(shared)
    return okm[:cc.KEY_LEN], okm[cc.KEY_LEN:]  # (client->server, server->client)


@dataclass
class ClientHello:
    """Client's half of the handshake. Keep this object until the server replies."""

    private: X25519PrivateKey = field(default_factory=X25519PrivateKey.generate)
    random: bytes = field(default_factory=lambda: os.urandom(RANDOM_LEN))

    @property
    def public(self) -> bytes:
        return raw_pub(self.private.public_key())

    def to_wire(self, tracer: Tracer | None = None) -> dict:
        (tracer or Tracer()).step(
            "Client: create a throwaway X25519 key pair",
            f"client public key -> {preview(self.public)}  (sent in the open)\n"
            f"client random     -> {preview(self.random)}\n"
            "The private half never leaves this computer.",
        )
        return {"client_pub": self.public.hex(), "client_random": self.random.hex()}


def server_accept(hello: dict, identity: Ed25519PrivateKey, tracer: Tracer | None = None) -> tuple[dict, "Session"]:
    """Server side: answer a ClientHello and create the session."""
    tracer = tracer or Tracer()
    try:
        client_pub = bytes.fromhex(hello["client_pub"])
        client_random = bytes.fromhex(hello["client_random"])
    except (KeyError, TypeError, ValueError):
        raise ChannelError("Malformed handshake.") from None
    if len(client_pub) != PUB_LEN or len(client_random) != RANDOM_LEN:
        raise ChannelError("Malformed handshake.")

    eph = X25519PrivateKey.generate()
    server_pub = raw_pub(eph.public_key())
    server_random = os.urandom(RANDOM_LEN)
    session_id = os.urandom(SESSION_ID_LEN)
    try:
        shared = eph.exchange(X25519PublicKey.from_public_bytes(client_pub))
    except ValueError:
        raise ChannelError("Invalid client public key.") from None
    c2s, s2c = _derive_keys(shared, client_random, server_random, client_pub, server_pub)
    identity_pub = raw_pub(identity.public_key())
    sig = identity.sign(_transcript(client_pub, client_random, server_pub, server_random, session_id))

    tracer.step(
        "Server: key exchange + sign the handshake",
        f"server public key -> {preview(server_pub)}\n"
        f"shared secret     -> {preview(shared)}  (never sent; client computes the same)\n"
        f"signed with identity key {fingerprint(identity_pub)}",
    )
    reply = {
        "session_id": session_id.hex(),
        "server_pub": server_pub.hex(),
        "server_random": server_random.hex(),
        "identity_pub": identity_pub.hex(),
        "signature": sig.hex(),
    }
    return reply, Session(session_id, send_key=s2c, recv_key=c2s, send_label=b"s2c", recv_label=b"c2s")


def client_finish(hello: ClientHello, reply: dict, expected_identity: bytes | None,
                  tracer: Tracer | None = None) -> tuple["Session", bytes]:
    """Client side: verify the server and create the session.

    expected_identity: the pinned server key, or None on first contact (trust on
    first use). Returns (session, server_identity_pub) so the caller can pin it.
    """
    tracer = tracer or Tracer()
    try:
        session_id = bytes.fromhex(reply["session_id"])
        server_pub = bytes.fromhex(reply["server_pub"])
        server_random = bytes.fromhex(reply["server_random"])
        identity_pub = bytes.fromhex(reply["identity_pub"])
        sig = bytes.fromhex(reply["signature"])
    except (KeyError, TypeError, ValueError):
        raise ChannelError("Malformed handshake reply.") from None
    if (len(session_id), len(server_pub), len(server_random), len(identity_pub)) != \
            (SESSION_ID_LEN, PUB_LEN, RANDOM_LEN, PUB_LEN):
        raise ChannelError("Malformed handshake reply.")

    if expected_identity is not None and identity_pub != expected_identity:
        tracer.step("Client: server identity MISMATCH",
                    f"expected {fingerprint(expected_identity)}\ngot      {fingerprint(identity_pub)}")
        raise ChannelError(
            "Server identity changed! Someone may be intercepting the connection "
            f"(expected {fingerprint(expected_identity)}, got {fingerprint(identity_pub)})."
        )
    try:
        Ed25519PublicKey.from_public_bytes(identity_pub).verify(
            sig, _transcript(hello.public, hello.random, server_pub, server_random, session_id))
    except (InvalidSignature, ValueError):
        raise ChannelError("Handshake signature is invalid: possible man-in-the-middle.") from None
    tracer.step("Client: verify server signature",
                f"signature OK from identity {fingerprint(identity_pub)}"
                + ("  (pinned key matches)" if expected_identity else "  (first contact)"))

    try:
        shared = hello.private.exchange(X25519PublicKey.from_public_bytes(server_pub))
    except ValueError:
        raise ChannelError("Invalid server public key.") from None
    c2s, s2c = _derive_keys(shared, hello.random, server_random, hello.public, server_pub)
    tracer.step(
        "Client: compute the same shared secret and session keys (HKDF)",
        f"shared secret          -> {preview(shared)}\n"
        f"client->server AES key -> {preview(c2s)}\n"
        f"server->client AES key -> {preview(s2c)}",
    )
    return Session(session_id, send_key=c2s, recv_key=s2c, send_label=b"c2s", recv_label=b"s2c"), identity_pub


# ---------- encrypted messages ----------

@dataclass
class Session:
    """One side of an established channel.

    Wire format of a record:  session_id (16) | seq (8) | ciphertext + tag
    The nonce is built from seq, so it never repeats; the receiver only accepts
    the next expected seq, so recorded messages can't be replayed.
    """

    session_id: bytes
    send_key: bytes
    recv_key: bytes
    send_label: bytes
    recv_label: bytes
    send_seq: int = 0
    recv_seq: int = 0

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + SEQ.pack(seq)

    def _aad(self, label: bytes, seq: int) -> bytes:
        return PROTOCOL + label + self.session_id + SEQ.pack(seq)

    def seal(self, plaintext: bytes, tracer: Tracer | None = None) -> bytes:
        seq = self.send_seq
        self.send_seq += 1
        _, ct = cc.encrypt(self.send_key, plaintext, self._aad(self.send_label, seq),
                           tracer=tracer, nonce=self._nonce(seq))
        return self.session_id + SEQ.pack(seq) + ct

    def open(self, record: bytes, tracer: Tracer | None = None) -> bytes:
        if len(record) < SESSION_ID_LEN + SEQ.size + cc.TAG_LEN:
            raise ChannelError("Record too short.")
        sid = record[:SESSION_ID_LEN]
        (seq,) = SEQ.unpack_from(record, SESSION_ID_LEN)
        if sid != self.session_id:
            raise ChannelError("Record belongs to a different session.")
        if seq != self.recv_seq:
            raise ChannelError(f"Unexpected sequence number {seq} (expected {self.recv_seq}): replayed or reordered.")
        try:
            pt = cc.decrypt(self.recv_key, self._nonce(seq), record[SESSION_ID_LEN + SEQ.size:],
                            self._aad(self.recv_label, seq), tracer=tracer)
        except cc.DecryptionError:
            raise ChannelError("Message failed authentication: tampered in transit.") from None
        self.recv_seq += 1
        return pt


def session_id_of(record: bytes) -> bytes:
    return record[:SESSION_ID_LEN]


# ---------- application messages (what's inside a record) ----------
# Format: 4-byte header length | JSON header | raw file bytes

_LEN = struct.Struct(">I")
MAX_HEADER = 64 * 1024


def pack_message(header: dict, data: bytes = b"") -> bytes:
    h = json.dumps(header, separators=(",", ":")).encode()
    return _LEN.pack(len(h)) + h + data


def unpack_message(blob: bytes) -> tuple[dict, bytes]:
    if len(blob) < _LEN.size:
        raise ChannelError("Message too short.")
    (n,) = _LEN.unpack_from(blob)
    if n > MAX_HEADER or len(blob) < _LEN.size + n:
        raise ChannelError("Malformed message.")
    try:
        header = json.loads(blob[_LEN.size:_LEN.size + n])
    except ValueError:
        raise ChannelError("Malformed message header.") from None
    if not isinstance(header, dict):
        raise ChannelError("Malformed message header.")
    return header, blob[_LEN.size + n:]
