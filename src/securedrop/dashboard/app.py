"""Stage 4: a web dashboard that follows one file through its whole life.

    securedrop serve        (terminal 1: the real server)
    securedrop dashboard    (terminal 2: opens http://127.0.0.1:8001)

The dashboard is a CLIENT of the real server. When you press "Send", it:
  1. takes your text or file              (your computer: readable)
  2. does the handshake                   (keys agreed, server verified)
  3. uploads it over the secure channel   (network: encrypted)
  4. looks at the server's disk           (at rest: encrypted with envelope keys)
  5. downloads it again                   (your computer: readable, checked equal)
  6. replays the upload with 1 byte flipped, like an attacker would (rejected)

Step 4 reads server_data directly, so the dashboard must run on the same machine
as the server. That's fine for a demo; a real client could never see the disk.
"""

import base64
import json
from collections.abc import Callable
from importlib import resources
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from ..at_rest.storage import HEADER_LEN, EncryptedFileStore, StoreError
from ..core.tracer import Tracer
from ..transit import channel as ch
from ..transit.client import ClientError, SecureDropClient

MAX_DEMO_BYTES = 1024 * 1024  # 1 MiB: it's for looking at, not bulk transfer
SHOW_BYTES = 256              # how many bytes of each blob to display


class RunRequest(BaseModel):
    name: str = "dashboard-demo.txt"
    content_b64: str


def _bytes_view(data: bytes) -> dict:
    """Hex and 'as text' views of bytes, like a network sniffer shows them."""
    head = data[:SHOW_BYTES]
    text = "".join(chr(b) if 32 <= b < 127 else "·" for b in head)
    return {"size": len(data), "hex": head.hex(" "), "text": text, "truncated": len(data) > SHOW_BYTES}


def _readable(data: bytes) -> str:
    try:
        s = data[:2000].decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary file, {len(data)} bytes>"
    return s + ("…" if len(data) > 2000 else "")


def _step_line(tracer: Tracer, prefix: str) -> str:
    """Pull one value out of the tracer's text, e.g. the shared secret."""
    for s in tracer.steps:
        for line in s.detail.splitlines():
            if line.strip().startswith(prefix):
                return line.split(" -> ", 1)[-1].strip()
    return ""


def _capture(client: SecureDropClient) -> list[tuple[str, bytes, bytes]]:
    """Record (path, request body, response body) for every request on the wire."""
    log, real_post = [], client.http.post

    def post(path, **kw):
        resp = real_post(path, **kw)
        body = kw.get("content")
        if body is None and "json" in kw:
            body = resp.request.content
        log.append((path, body or b"", resp.content))
        return resp
    client.http.post = post
    return log


def run_journey(name: str, data: bytes, server_url: str, data_dir: Path | None,
                known_hosts: Path | None, http_factory: Callable[[], httpx.Client] | None) -> dict:
    def new_client(tracer: Tracer) -> SecureDropClient:
        http = http_factory() if http_factory else None
        return SecureDropClient(server_url, known_hosts=known_hosts, http=http, tracer=tracer)

    hops = []

    # 1. the original
    hops.append({
        "title": "Your file", "where": "Your computer", "state": "readable",
        "explain": "This is the file before anything happens to it. Anyone with access to your computer can read it.",
        "fields": [{"label": "Name", "value": name}, {"label": "Size", "value": f"{len(data)} bytes"},
                   {"label": "Content", "value": _readable(data), "mono": True}],
    })

    # 2-3. handshake + upload
    tracer = Tracer()
    with new_client(tracer) as c:
        wire = _capture(c)
        header = {"op": "upload", "name": name}
        c.request(header, data)
        hs_req = next(b for p, b, _ in wire if p == "/handshake")
        hs_reply = next(r for p, _, r in wire if p == "/handshake")
        up_req, up_resp = next((b, r) for p, b, r in wire if p == "/secure")
        reply = json.loads(hs_reply)
        client_pub = json.loads(hs_req)["client_pub"]

        hops.append({
            "title": "Handshake", "where": "Network", "state": "setup",
            "explain": "Before sending anything, your computer and the server agree on a secret key. "
                       "They only exchange PUBLIC keys; each side combines its own private key with the other's "
                       "public key and gets the same secret. The server also signs the exchange so you know it's really it.",
            "fields": [
                {"label": "Your public key (sent)", "value": client_pub, "mono": True},
                {"label": "Server public key (sent)", "value": reply["server_pub"], "mono": True},
                {"label": "Shared secret (NEVER sent)", "value": _step_line(tracer, "shared secret"), "mono": True},
                {"label": "Server identity", "value": ch.fingerprint(bytes.fromhex(reply["identity_pub"])) + "  ✓ signature verified"},
                {"label": "Your → server key", "value": _step_line(tracer, "client->server AES key"), "mono": True},
                {"label": "Server → you key", "value": _step_line(tracer, "server->client AES key"), "mono": True},
            ],
        })
        hops.append({
            "title": "On the network", "where": "Wi-Fi, routers, internet", "state": "encrypted",
            "explain": "This is what someone sniffing the network captures. Left: what they'd see with no encryption. "
                       "Right: what they actually see. Even the file name is hidden.",
            "compare": {
                "without": _bytes_view(ch.pack_message(header, data)),
                "with": _bytes_view(up_req),
            },
            "fields": [{"label": "Server reply (also encrypted)", "value": f"{len(up_resp)} bytes"}],
        })

    # 4. on the server's disk
    keyring = Path(data_dir) / "keys" / "keyring.json" if data_dir else None
    if keyring and keyring.is_file():
        info = EncryptedFileStore(data_dir).inspect(name)
        on_disk = (Path(data_dir) / "store" / f"{name}.sdenc").read_bytes()
        hops.append({
            "title": "On the server's disk", "where": "Server storage", "state": "encrypted",
            "explain": "The server decrypted the network layer, then re-encrypted the file for storage with its own "
                       "random data key. That data key is itself locked with the master key. Someone who steals the "
                       "disk gets only this.",
            "bytes": _bytes_view(on_disk[HEADER_LEN:]),
            "fields": [
                {"label": "Stored as", "value": info["file"], "mono": True},
                {"label": "Master key id", "value": info["master_key_id"], "mono": True},
                {"label": "Wrapped data key", "value": info["wrapped_data_key"], "mono": True},
                {"label": "Your text anywhere on disk?", "value": "YES ✗" if data and data in on_disk else "No ✓"},
            ],
        })
    else:
        hops.append({
            "title": "On the server's disk", "where": "Server storage", "state": "unknown",
            "explain": f"The dashboard can't see the server's data folder ({data_dir}). Run the dashboard in the same "
                       "folder as the server, or pass --data-dir.",
            "fields": [],
        })

    # 5. back on your computer
    with new_client(Tracer()) as c:
        _, back = c.request({"op": "download", "name": name})
    hops.append({
        "title": "Downloaded back", "where": "Your computer", "state": "readable",
        "explain": "The server unlocked the data key, decrypted the file, and sent it back over a new encrypted "
                   "session. Your computer decrypted it.",
        "fields": [{"label": "Content", "value": _readable(back), "mono": True},
                   {"label": "Identical to the original?", "value": "Yes ✓" if back == data else "NO ✗"}],
    })

    # 6. attacker flips one byte
    with new_client(Tracer()) as c:
        c.connect()
        record = bytearray(c.session.seal(ch.pack_message({"op": "list"})))
        record[-5] ^= 0x01
        r = c.http.post("/secure", content=bytes(record))
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
    hops.append({
        "title": "Attacker changes one byte", "where": "Network", "state": "blocked" if r.status_code == 400 else "danger",
        "explain": "We sent a message and flipped a single bit on the way, like an attacker in the middle would. "
                   "The authentication tag no longer matches, so the server refuses it.",
        "fields": [{"label": "Server answer", "value": f"{r.status_code}: {detail}"}],
    })
    return {"ok": True, "hops": hops}


def create_dashboard_app(server_url: str, data_dir: Path | None = Path("server_data"),
                         known_hosts: Path | None = None,
                         http_factory: Callable[[], httpx.Client] | None = None) -> FastAPI:
    app = FastAPI(title="SecureDrop dashboard", version="0.4.0")
    page = resources.files("securedrop.dashboard").joinpath("index.html").read_text(encoding="utf-8")

    @app.get("/", response_class=HTMLResponse)
    def index():
        return page

    @app.post("/api/run")
    def run(req: RunRequest):
        try:
            EncryptedFileStore.check_name(req.name)
        except StoreError as e:
            raise HTTPException(400, str(e)) from None
        try:
            data = base64.b64decode(req.content_b64, validate=True)
        except ValueError:
            raise HTTPException(400, "Content is not valid base64.") from None
        if len(data) > MAX_DEMO_BYTES:
            raise HTTPException(413, "The dashboard demo takes files up to 1 MiB.")
        try:
            return run_journey(req.name, data, server_url, data_dir, known_hosts, http_factory)
        except ClientError as e:
            raise HTTPException(502, f"{e}  (Is `securedrop serve` running?)") from None
        except StoreError as e:
            raise HTTPException(500, str(e)) from None

    return app
