"""Core crypto building blocks, shared by every stage of the project.

- Key derivation: Argon2id turns a human password into a 256-bit key.
- Encryption:     AES-256-GCM encrypts AND authenticates the data, so any
                  tampering (or a wrong key) is detected on decryption.
"""

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .tracer import Tracer, preview, text_preview

KEY_LEN = 32     # 256-bit AES key
SALT_LEN = 16    # random per file, so the same password gives different keys
NONCE_LEN = 12   # GCM standard; must never repeat for the same key
TAG_LEN = 16     # GCM authentication tag, appended to the ciphertext


class DecryptionError(Exception):
    """Wrong key/password, or the data was modified."""


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost settings. Defaults follow RFC 9106's recommended profile."""

    memory_kib: int = 64 * 1024  # 64 MiB of RAM per guess: slows down attackers
    iterations: int = 3
    lanes: int = 4

    # Limits applied to params read from a file, so a crafted file can't make
    # us allocate huge amounts of memory or spin forever.
    MAX_MEMORY_KIB = 1024 * 1024  # 1 GiB
    MAX_ITERATIONS = 20
    MAX_LANES = 16

    def validate(self) -> None:
        if not (1 <= self.lanes <= self.MAX_LANES):
            raise ValueError(f"lanes must be 1..{self.MAX_LANES}")
        if not (1 <= self.iterations <= self.MAX_ITERATIONS):
            raise ValueError(f"iterations must be 1..{self.MAX_ITERATIONS}")
        if not (8 * self.lanes <= self.memory_kib <= self.MAX_MEMORY_KIB):
            raise ValueError("memory_kib out of allowed range")


def derive_key(password: str, salt: bytes, params: KdfParams, tracer: Tracer | None = None) -> bytes:
    """Stretch a password into a 256-bit key with Argon2id."""
    tracer = tracer or Tracer()
    params.validate()
    kdf = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_kib,
    )
    key = kdf.derive(password.encode("utf-8"))
    tracer.step(
        "Derive key from password (Argon2id)",
        f"password -> {len(password)} characters (never stored)\n"
        f"salt     -> {preview(salt)}\n"
        f"cost     -> {params.memory_kib // 1024} MiB memory, {params.iterations} passes, {params.lanes} lanes\n"
        f"key      -> {preview(key)}  (256 bits, kept only in memory)",
    )
    return key


def new_nonce(tracer: Tracer | None = None) -> bytes:
    """Fresh random 96-bit nonce."""
    nonce = os.urandom(NONCE_LEN)
    (tracer or Tracer()).step(
        "Generate a random nonce",
        f"nonce -> {preview(nonce)}\n"
        "A fresh nonce each time means encrypting the same data twice gives different output.",
    )
    return nonce


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", tracer: Tracer | None = None,
            nonce: bytes | None = None) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt. Returns (nonce, ciphertext_with_tag).

    Pass `nonce` only if you generated it yourself with new_nonce() (e.g. because
    it has to be inside the AAD); never reuse a nonce with the same key.
    """
    tracer = tracer or Tracer()
    if nonce is None:
        nonce = new_nonce(tracer)
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    tracer.step(
        "Encrypt with AES-256-GCM",
        f"plaintext  -> {len(plaintext)} bytes: {text_preview(plaintext)}\n"
        f"ciphertext -> {len(ct) - TAG_LEN} bytes: {preview(ct[:-TAG_LEN])}\n"
        f"auth tag   -> {preview(ct[-TAG_LEN:])}\n"
        f"authenticated header (AAD) -> {len(aad)} bytes (not secret, but tamper-proof)",
    )
    return nonce, ct


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"", tracer: Tracer | None = None) -> bytes:
    """AES-256-GCM decrypt; raises DecryptionError if the tag doesn't verify."""
    tracer = tracer or Tracer()
    try:
        pt = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        tracer.step(
            "Verify auth tag: FAILED",
            "The tag doesn't match: either the key is wrong or the data/header was changed.\n"
            "Nothing is decrypted or written.",
        )
        raise DecryptionError("Wrong password, or the file has been tampered with.") from None
    tracer.step(
        "Verify auth tag and decrypt (AES-256-GCM)",
        f"tag OK -> data is authentic and unmodified\n"
        f"plaintext -> {len(pt)} bytes: {text_preview(pt)}",
    )
    return pt
