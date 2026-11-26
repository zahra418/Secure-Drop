"""Stage 2 server: FastAPI endpoints for the secure channel.

    POST /handshake   JSON in/out: key exchange, server proves its identity
    POST /secure      encrypted record in, encrypted record out
    POST /plain       same messages with NO encryption (demo only, off by default)

Inside a record is an application message: upload / download / list.
Stage 2 stores files as-is on disk; stage 3 adds encryption at rest.
"""

import re
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response

from . import channel as ch
from .tracer import LogTracer, Tracer, preview, text_preview
from .vault import atomic_write

MAX_BODY = 50 * 1024 * 1024  # 50 MiB per request
SESSION_TTL = 30 * 60        # seconds a session stays usable without activity
MAX_SESSIONS = 1000
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class StoreError(Exception):
    pass


class FileStore:
    """Where uploaded files live. Stage 3 replaces this with an encrypted store."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise StoreError("Invalid file name (letters, digits, . _ - only; max 128).")
        return self.root / name

    def put(self, name: str, data: bytes) -> None:
        atomic_write(self._path(name), data, overwrite=True)

    def get(self, name: str) -> bytes:
        p = self._path(name)
        if not p.is_file():
            raise StoreError(f"No such file: {name}")
        return p.read_bytes()

    def list(self) -> list[dict]:
        return [{"name": p.name, "size": p.stat().st_size}
                for p in sorted(self.root.iterdir()) if p.is_file() and _NAME_RE.match(p.name)]


class SessionStore:
    """In-memory sessions with expiry and a cap, so clients can't exhaust memory."""

    def __init__(self, ttl: float = SESSION_TTL, max_sessions: int = MAX_SESSIONS):
        self.ttl, self.max = ttl, max_sessions
        self._lock = threading.Lock()
        self._items: dict[bytes, tuple[ch.Session, threading.Lock, float]] = {}

    def _expire(self, now: float) -> None:
        for sid in [s for s, (_, _, t) in self._items.items() if now - t > self.ttl]:
            del self._items[sid]

    def add(self, session: ch.Session) -> None:
        with self._lock:
            now = time.monotonic()
            self._expire(now)
            if len(self._items) >= self.max:
                raise HTTPException(503, "Too many active sessions, try again later.")
            self._items[session.session_id] = (session, threading.Lock(), now)

    def get(self, sid: bytes) -> tuple[ch.Session, threading.Lock]:
        with self._lock:
            now = time.monotonic()
            self._expire(now)
            if sid not in self._items:
                raise HTTPException(401, "Unknown or expired session: do a new handshake.")
            s, lock, _ = self._items[sid]
            self._items[sid] = (s, lock, now)
            return s, lock


def handle(store: FileStore, header: dict, data: bytes) -> tuple[dict, bytes]:
    """The application itself: same logic whether the transport is encrypted or not."""
    op = header.get("op")
    try:
        if op == "upload":
            store.put(header.get("name"), data)
            return {"ok": True, "name": header["name"], "size": len(data)}, b""
        if op == "download":
            return {"ok": True, "name": header.get("name")}, store.get(header.get("name"))
        if op == "list":
            return {"ok": True, "files": store.list()}, b""
        return {"ok": False, "error": f"Unknown operation: {op!r}"}, b""
    except StoreError as e:
        return {"ok": False, "error": str(e)}, b""


async def _read_body(request: Request) -> bytes:
    cl = request.headers.get("content-length")
    if cl is not None and (not cl.isdigit() or int(cl) > MAX_BODY):
        raise HTTPException(413, f"Request too large (max {MAX_BODY // (1024 * 1024)} MiB).")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, f"Request too large (max {MAX_BODY // (1024 * 1024)} MiB).")
    return bytes(body)


def create_app(data_dir: Path = Path("server_data"), allow_plaintext: bool = False,
               wiretap: bool = False) -> FastAPI:
    data_dir = Path(data_dir)
    identity = ch.load_or_create_identity(data_dir / "identity.key")
    store = FileStore(data_dir / "files")
    sessions = SessionStore()

    app = FastAPI(title="SecureDrop", version="0.2.0")
    app.state.identity_fingerprint = ch.fingerprint(ch.raw_pub(identity.public_key()))

    def tap(title: str, raw: bytes) -> None:
        if wiretap:
            LogTracer().step(f"WIRE {title}",
                                      f"{len(raw)} bytes: {preview(raw, 48)}\nas text: {text_preview(raw)}")

    @app.get("/health")
    def health():
        return {"ok": True, "identity": app.state.identity_fingerprint}

    @app.post("/handshake")
    async def handshake(request: Request):
        tap("<- handshake", await request.body())
        try:
            hello = await request.json()
            if not isinstance(hello, dict):
                raise ch.ChannelError("Malformed handshake.")
            reply, session = ch.server_accept(hello, identity, LogTracer() if wiretap else Tracer())
        except (ValueError, ch.ChannelError) as e:
            raise HTTPException(400, str(e) or "Malformed handshake.") from None
        sessions.add(session)
        return reply

    @app.post("/secure")
    async def secure(request: Request):
        record = await _read_body(request)
        tap("<- request (what a network sniffer sees)", record)
        session, lock = sessions.get(ch.session_id_of(record))
        with lock:
            try:
                header, data = ch.unpack_message(session.open(record))
            except ch.ChannelError as e:
                raise HTTPException(400, str(e)) from None
            if wiretap:
                print(f"    decrypted -> {header}" + (f" + {len(data)} bytes of file data" if data else ""))
            out = session.seal(ch.pack_message(*handle(store, header, data)))
        tap("-> response", out)
        return Response(out, media_type="application/octet-stream")

    @app.post("/plain")
    async def plain(request: Request):
        if not allow_plaintext:
            raise HTTPException(404, "Plaintext mode is disabled on this server.")
        blob = await _read_body(request)
        tap("<- PLAINTEXT request (what a network sniffer sees)", blob)
        try:
            header, data = ch.unpack_message(blob)
        except ch.ChannelError as e:
            raise HTTPException(400, str(e)) from None
        out = ch.pack_message(*handle(store, header, data))
        tap("-> PLAINTEXT response", out)
        return Response(out, media_type="application/octet-stream")

    return app
