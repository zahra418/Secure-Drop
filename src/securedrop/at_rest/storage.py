"""Stage 3: encrypted storage on the server (envelope encryption).

    master key (one, in the keyring)
        └── locks ("wraps") a data key per file
                └── which encrypts that file's contents

Why not encrypt every file with the master key directly?
  - Each file gets its own key, so one leaked data key exposes one file, not all.
  - The master key only ever touches tiny 32-byte data keys. In real systems it
    lives in a KMS/HSM and never leaves it; only data keys travel.
  - Rotating the master key means re-wrapping the small data keys, not
    re-encrypting every file. See `rotate_master_key`.

On-disk file  <name>.sdenc  (integers big-endian):

    offset  size  field
    0       4     magic  b"SDE1"
    4       1     format version (1)
    5       8     id of the master key that wrapped the data key
    13      12    nonce used to wrap the data key
    25      48    wrapped data key (32-byte key + 16-byte tag)
    73      12    nonce used to encrypt the file
    85      ...   file ciphertext + 16-byte tag

The file's name is part of the authenticated data, so swapping or renaming
files on disk is detected. The wrap fields are NOT part of the file's
authenticated data, so key rotation can rewrite them without touching the
file ciphertext.
"""

import contextlib
import json
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from ..core import crypto_core as cc
from ..core.tracer import Tracer, preview, text_preview
from .vault import atomic_write

try:  # cross-process lock so key rotation can't race with uploads (Mac/Linux)
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

MAGIC = b"SDE1"
VERSION = 1
KEY_ID_LEN = 8
WRAPPED_LEN = cc.KEY_LEN + cc.TAG_LEN
_HEADER = struct.Struct(f">4sB{KEY_ID_LEN}s{cc.NONCE_LEN}s{WRAPPED_LEN}s{cc.NONCE_LEN}s")
HEADER_LEN = _HEADER.size  # 85
SUFFIX = ".sdenc"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class StoreError(Exception):
    """Bad name, missing file, or a stored file that fails to decrypt."""


# ---------- master keys ----------

class Keyring:
    """The master keys, kept in a JSON file readable only by the server's user.

    {"active": "<key id>", "keys": {"<key id>": "<key hex>", ...}}

    Several keys can exist during rotation; new files always use the active one.
    In production this would be a KMS (AWS KMS, Google Cloud KMS, Vault...) and
    the keys would never sit on the same disk as the data.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
            if not isinstance(data, dict) or data.get("active") not in data.get("keys", {}):
                raise ValueError
            return data
        except FileNotFoundError:
            return self._create()
        except ValueError:
            raise StoreError(f"Keyring {self.path} is corrupted.") from None

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.path, json.dumps(data, indent=2).encode(), overwrite=True)
        os.chmod(self.path, 0o600)

    def _create(self) -> dict:
        kid = os.urandom(KEY_ID_LEN).hex()
        data = {"active": kid, "keys": {kid: os.urandom(cc.KEY_LEN).hex()}}
        self._save(data)
        return data

    def active(self) -> tuple[bytes, bytes]:
        data = self._load()
        kid = data["active"]
        return bytes.fromhex(kid), bytes.fromhex(data["keys"][kid])

    def get(self, key_id: bytes) -> bytes:
        key = self._load()["keys"].get(key_id.hex())
        if key is None:
            raise StoreError(f"Master key {key_id.hex()} is not in the keyring.")
        return bytes.fromhex(key)

    def add_and_activate(self) -> bytes:
        data = self._load()
        kid = os.urandom(KEY_ID_LEN).hex()
        data["keys"][kid] = os.urandom(cc.KEY_LEN).hex()
        data["active"] = kid
        self._save(data)
        return bytes.fromhex(kid)

    def retire_all_except(self, key_id: bytes) -> list[str]:
        data = self._load()
        gone = [k for k in data["keys"] if k != key_id.hex()]
        data["keys"] = {key_id.hex(): data["keys"][key_id.hex()]}
        data["active"] = key_id.hex()
        self._save(data)
        return gone

    def ids(self) -> list[str]:
        return list(self._load()["keys"])


# ---------- the encrypted file store ----------

@dataclass(frozen=True)
class _Header:
    key_id: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes
    data_nonce: bytes

    def pack(self) -> bytes:
        return _HEADER.pack(MAGIC, VERSION, self.key_id, self.wrap_nonce, self.wrapped_dek, self.data_nonce)

    @classmethod
    def unpack(cls, blob: bytes) -> "_Header":
        if len(blob) < HEADER_LEN + cc.TAG_LEN:
            raise StoreError("Stored file is truncated.")
        magic, version, kid, wn, wd, dn = _HEADER.unpack_from(blob)
        if magic != MAGIC or version != VERSION:
            raise StoreError("Stored file has an unknown format.")
        return cls(kid, wn, wd, dn)


def _wrap_aad(name: str, key_id: bytes) -> bytes:
    return b"securedrop-dek" + MAGIC + bytes([VERSION]) + key_id + name.encode()


def _data_aad(name: str, data_nonce: bytes) -> bytes:
    return b"securedrop-data" + MAGIC + bytes([VERSION]) + data_nonce + name.encode()


class EncryptedFileStore:
    """Drop-in replacement for stage 2's FileStore: same put / get / list."""

    def __init__(self, data_dir: Path):
        data_dir = Path(data_dir)
        self.root = data_dir / "store"
        self.root.mkdir(parents=True, exist_ok=True)
        self.keyring = Keyring(data_dir / "keys" / "keyring.json")
        self._lock_path = data_dir / "keys" / ".lock"
        self.keyring.active()  # create the keyring on first run

    @contextlib.contextmanager
    def _locked(self, exclusive: bool):
        if fcntl is None:
            yield
            return
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._lock_path, "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    @staticmethod
    def check_name(name) -> str:
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise StoreError("Invalid file name (letters, digits, . _ - only; max 128).")
        return name

    def _path(self, name: str) -> Path:
        return self.root / (self.check_name(name) + SUFFIX)

    def _unwrap(self, name: str, hdr: _Header, tracer: Tracer) -> bytes:
        master = self.keyring.get(hdr.key_id)
        try:
            dek = cc.decrypt(master, hdr.wrap_nonce, hdr.wrapped_dek, _wrap_aad(name, hdr.key_id))
        except cc.DecryptionError:
            raise StoreError(f"Stored file {name!r} is corrupted or was tampered with (key check failed).") from None
        tracer.step("Unwrap the data key with the master key",
                    f"master key id -> {hdr.key_id.hex()}\n"
                    f"wrapped key   -> {preview(hdr.wrapped_dek)}\n"
                    f"data key      -> {preview(dek)}")
        return dek

    def _wrap(self, name: str, dek: bytes) -> tuple[bytes, bytes, bytes]:
        key_id, master = self.keyring.active()
        wrap_nonce, wrapped = cc.encrypt(master, dek, _wrap_aad(name, key_id))
        return key_id, wrap_nonce, wrapped

    # --- the three operations the server uses ---

    def put(self, name: str, data: bytes, tracer: Tracer | None = None) -> None:
        tracer = tracer or Tracer()
        path = self._path(name)
        with self._locked(exclusive=False):
            dek = os.urandom(cc.KEY_LEN)
            tracer.step("Generate a fresh data key for this file",
                        f"data key -> {preview(dek)}  (used for this one file only)")
            data_nonce = cc.new_nonce()
            _, ct = cc.encrypt(dek, data, _data_aad(name, data_nonce), nonce=data_nonce)
            tracer.step("Encrypt the file with the data key (AES-256-GCM)",
                        f"plaintext  -> {len(data)} bytes: {text_preview(data)}\n"
                        f"ciphertext -> {preview(ct[:-cc.TAG_LEN])}")
            key_id, wrap_nonce, wrapped = self._wrap(name, dek)
            tracer.step("Wrap (encrypt) the data key with the master key",
                        f"master key id -> {key_id.hex()}\n"
                        f"wrapped key   -> {preview(wrapped)}\n"
                        "Only the wrapped key is stored; the master key stays in the keyring.")
            blob = _Header(key_id, wrap_nonce, wrapped, data_nonce).pack() + ct
            atomic_write(path, blob, overwrite=True)
        tracer.step("Store on disk", f"{path.name} -> {len(blob)} bytes "
                    f"(header {HEADER_LEN} + ciphertext {len(ct) - cc.TAG_LEN} + tag {cc.TAG_LEN})")

    def get(self, name: str, tracer: Tracer | None = None) -> bytes:
        tracer = tracer or Tracer()
        path = self._path(name)
        with self._locked(exclusive=False):
            if not path.is_file():
                raise StoreError(f"No such file: {name}")
            blob = path.read_bytes()
            hdr = _Header.unpack(blob)
            tracer.step("Read encrypted file from disk", f"{path.name} -> {len(blob)} bytes")
            dek = self._unwrap(name, hdr, tracer)
        try:
            data = cc.decrypt(dek, hdr.data_nonce, blob[HEADER_LEN:], _data_aad(name, hdr.data_nonce))
        except cc.DecryptionError:
            raise StoreError(f"Stored file {name!r} is corrupted or was tampered with.") from None
        tracer.step("Decrypt the file with the data key", f"plaintext -> {len(data)} bytes: {text_preview(data)}")
        return data

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.root.glob("*" + SUFFIX)):
            name = p.name[: -len(SUFFIX)]
            if _NAME_RE.match(name):
                out.append({"name": name, "size": max(p.stat().st_size - HEADER_LEN - cc.TAG_LEN, 0)})
        return out

    # --- admin ---

    def inspect(self, name: str) -> dict:
        """What someone who stole the disk (but not the keyring) would see."""
        path = self._path(name)
        if not path.is_file():
            raise StoreError(f"No such file: {name}")
        blob = path.read_bytes()
        hdr = _Header.unpack(blob)
        return {
            "file": str(path),
            "total_bytes": len(blob),
            "format": f"{MAGIC.decode()} v{VERSION}",
            "master_key_id": hdr.key_id.hex(),
            "wrapped_data_key": hdr.wrapped_dek.hex(),
            "data_nonce": hdr.data_nonce.hex(),
            "ciphertext_bytes": len(blob) - HEADER_LEN - cc.TAG_LEN,
            "ciphertext_preview": preview(blob[HEADER_LEN:-cc.TAG_LEN]),
        }

    def rotate_master_key(self, tracer: Tracer | None = None) -> dict:
        """Make a new master key and re-wrap every data key with it.

        File contents are NOT re-encrypted: only each file's 48-byte wrapped key
        changes. Old master keys are deleted only after every file has moved,
        so a crash halfway leaves everything readable; just run it again.
        """
        tracer = tracer or Tracer()
        with self._locked(exclusive=True):
            new_id = self.keyring.add_and_activate()
            _, new_master = self.keyring.active()
            tracer.step("Create a new master key", f"new master key id -> {new_id.hex()}")
            moved = 0
            for item in self.list():
                name = item["name"]
                path = self._path(name)
                blob = path.read_bytes()
                hdr = _Header.unpack(blob)
                if hdr.key_id == new_id:
                    continue
                dek = self._unwrap(name, hdr, Tracer())
                wrap_nonce, wrapped = cc.encrypt(new_master, dek, _wrap_aad(name, new_id))
                atomic_write(path, _Header(new_id, wrap_nonce, wrapped, hdr.data_nonce).pack() + blob[HEADER_LEN:],
                             overwrite=True)
                moved += 1
                tracer.step(f"Re-wrap data key of {name}",
                            f"{hdr.key_id.hex()} -> {new_id.hex()}  (file ciphertext unchanged)")
            retired = self.keyring.retire_all_except(new_id)
            tracer.step("Delete old master keys", ", ".join(retired) or "none")
        return {"new_key_id": new_id.hex(), "files_rewrapped": moved, "retired_keys": retired}
