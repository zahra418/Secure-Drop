"""Stage 1: password-protected file vault (encryption at rest).

.vault file layout (all integers big-endian):

    offset  size  field
    0       4     magic  b"SDV1"
    4       1     format version (1)
    5       4     Argon2id memory cost (KiB)
    9       4     Argon2id iterations
    13      1     Argon2id lanes
    14      16    salt
    30      12    nonce
    42      ...   ciphertext + 16-byte GCM tag

The 42-byte header is passed to AES-GCM as "associated data": it stays readable
(we need the salt and nonce to decrypt), but changing any byte of it makes
decryption fail.
"""

import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..core import crypto_core as cc
from ..core.tracer import Tracer, preview

MAGIC = b"SDV1"
VERSION = 1
_HEADER = struct.Struct(f">4sBIIB{cc.SALT_LEN}s{cc.NONCE_LEN}s")
HEADER_LEN = _HEADER.size  # 42
EXTENSION = ".vault"


class VaultError(Exception):
    """Any problem reading, writing or decrypting a vault file."""


@dataclass(frozen=True)
class VaultHeader:
    params: cc.KdfParams
    salt: bytes
    nonce: bytes

    def pack(self) -> bytes:
        p = self.params
        return _HEADER.pack(MAGIC, VERSION, p.memory_kib, p.iterations, p.lanes, self.salt, self.nonce)

    @classmethod
    def unpack(cls, blob: bytes) -> "VaultHeader":
        if len(blob) < HEADER_LEN + cc.TAG_LEN:
            raise VaultError("Not a vault file (too short).")
        magic, version, mem, iters, lanes, salt, nonce = _HEADER.unpack_from(blob)
        if magic != MAGIC:
            raise VaultError("Not a vault file (bad magic bytes).")
        if version != VERSION:
            raise VaultError(f"Unsupported vault version {version}.")
        params = cc.KdfParams(memory_kib=mem, iterations=iters, lanes=lanes)
        try:
            params.validate()
        except ValueError as e:
            raise VaultError(f"Vault header has unsafe key-derivation settings: {e}") from None
        return cls(params, salt, nonce)


# ---------- bytes in, bytes out (reused by later stages) ----------

def seal(plaintext: bytes, password: str, params: cc.KdfParams | None = None,
         tracer: Tracer | None = None) -> bytes:
    """Encrypt bytes with a password and return a complete .vault blob."""
    if not password:
        raise VaultError("Password must not be empty.")
    tracer = tracer or Tracer()
    params = params or cc.KdfParams()

    salt = os.urandom(cc.SALT_LEN)
    tracer.step("Generate a random salt", f"salt -> {preview(salt)}\n"
                "Stored in the file; it makes each file's key unique even with the same password.")
    key = cc.derive_key(password, salt, params, tracer)

    # The nonce is part of the header, and the header is the AAD, so pick the
    # nonce first, build the header, then encrypt with that exact nonce.
    nonce = cc.new_nonce(tracer)
    header = VaultHeader(params, salt, nonce).pack()
    tracer.step("Build file header (readable by anyone, but protected by the auth tag)",
                f"header -> {HEADER_LEN} bytes: magic, version, Argon2 settings, salt, nonce")
    _, ct = cc.encrypt(key, plaintext, aad=header, tracer=tracer, nonce=nonce)
    blob = header + ct
    tracer.step("Assemble vault file", f"header ({HEADER_LEN}) + ciphertext + tag ({cc.TAG_LEN}) = {len(blob)} bytes")
    return blob


def open_sealed(blob: bytes, password: str, tracer: Tracer | None = None) -> bytes:
    """Decrypt a .vault blob. Raises VaultError on wrong password or tampering."""
    tracer = tracer or Tracer()
    hdr = VaultHeader.unpack(blob)
    tracer.step("Read file header",
                f"salt  -> {preview(hdr.salt)}\nnonce -> {preview(hdr.nonce)}\n"
                f"Argon2id -> {hdr.params.memory_kib // 1024} MiB, {hdr.params.iterations} passes, {hdr.params.lanes} lanes")
    key = cc.derive_key(password, hdr.salt, hdr.params, tracer)
    try:
        return cc.decrypt(key, hdr.nonce, blob[HEADER_LEN:], aad=blob[:HEADER_LEN], tracer=tracer)
    except cc.DecryptionError as e:
        raise VaultError(str(e)) from None


# ---------- file helpers ----------

def atomic_write(path: Path, data: bytes, overwrite: bool) -> None:
    """Write to a temp file then rename, so a crash never leaves a half-written file."""
    if path.exists() and not overwrite:
        raise VaultError(f"{path} already exists (use --force to overwrite).")
    fd, tmp = tempfile.mkstemp(dir=path.parent or Path("."), prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def lock_file(src: Path, password: str, dst: Path | None = None, overwrite: bool = False,
              params: cc.KdfParams | None = None, tracer: Tracer | None = None) -> Path:
    src = Path(src)
    if not src.is_file():
        raise VaultError(f"{src} is not a file.")
    dst = Path(dst) if dst else src.with_name(src.name + EXTENSION)
    tracer = tracer or Tracer()
    data = src.read_bytes()
    tracer.step("Read plaintext file", f"{src} -> {len(data)} bytes")
    atomic_write(dst, seal(data, password, params, tracer), overwrite)
    tracer.step("Write encrypted file", f"{dst}  (original left untouched)")
    return dst


def unlock_file(src: Path, password: str, dst: Path | None = None, overwrite: bool = False,
                tracer: Tracer | None = None) -> Path:
    src = Path(src)
    if not src.is_file():
        raise VaultError(f"{src} is not a file.")
    if dst is None:
        if src.suffix != EXTENSION:
            raise VaultError(f"Can't guess output name: {src} doesn't end in {EXTENSION}; pass -o.")
        dst = src.with_suffix("")
    dst = Path(dst)
    tracer = tracer or Tracer()
    blob = src.read_bytes()
    tracer.step("Read encrypted file", f"{src} -> {len(blob)} bytes")
    atomic_write(dst, open_sealed(blob, password, tracer), overwrite)
    tracer.step("Write decrypted file", f"{dst}")
    return dst


def inspect_file(src: Path) -> dict:
    """Show what anyone can see in a vault file without the password."""
    blob = Path(src).read_bytes()
    hdr = VaultHeader.unpack(blob)
    return {
        "file": str(src),
        "total_bytes": len(blob),
        "format": f"{MAGIC.decode()} v{VERSION}",
        "kdf": f"Argon2id, {hdr.params.memory_kib // 1024} MiB, {hdr.params.iterations} passes, {hdr.params.lanes} lanes",
        "cipher": "AES-256-GCM",
        "salt": hdr.salt.hex(),
        "nonce": hdr.nonce.hex(),
        "ciphertext_bytes": len(blob) - HEADER_LEN - cc.TAG_LEN,
        "ciphertext_preview": preview(blob[HEADER_LEN:-cc.TAG_LEN]),
        "auth_tag": blob[-cc.TAG_LEN:].hex(),
    }
