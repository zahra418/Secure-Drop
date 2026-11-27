"""Stage 2 client: talks to the server over the secure channel.

The first time you connect to a server, its identity key is saved in
~/.securedrop/known_hosts.json. If it ever changes, the client refuses to
connect, because that's what a man-in-the-middle attack would look like.
"""

import json
import os
from pathlib import Path

import httpx

from ..core.tracer import Tracer, preview, text_preview
from . import channel as ch

DEFAULT_URL = os.environ.get("SECUREDROP_URL", "http://127.0.0.1:8000")


def default_known_hosts() -> Path:
    return Path(os.environ.get("SECUREDROP_KNOWN_HOSTS", Path.home() / ".securedrop" / "known_hosts.json"))


class ClientError(Exception):
    pass


class KnownHosts:
    def __init__(self, path: Path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError:
            raise ClientError(f"{self.path} is corrupted; fix or delete it.") from None

    def get(self, url: str) -> bytes | None:
        v = self._load().get(url)
        return bytes.fromhex(v) if v else None

    def add(self, url: str, identity_pub: bytes) -> None:
        data = self._load()
        data[url] = identity_pub.hex()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2))


class SecureDropClient:
    def __init__(self, url: str = DEFAULT_URL, *, plaintext: bool = False,
                 known_hosts: Path | None = None, http: httpx.Client | None = None,
                 tracer: Tracer | None = None):
        self.url = url.rstrip("/")
        self.plaintext = plaintext
        self.known = KnownHosts(known_hosts or default_known_hosts())
        self.http = http or httpx.Client(base_url=self.url, timeout=60)
        self.tracer = tracer or Tracer()
        self.session: ch.Session | None = None

    # --- transport ---

    def _post(self, path: str, **kw) -> httpx.Response:
        try:
            r = self.http.post(path, **kw)
        except httpx.HTTPError as e:
            raise ClientError(f"Can't reach server at {self.url}: {e}") from None
        if r.status_code != 200:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ClientError(f"Server error {r.status_code}: {detail}")
        return r

    def connect(self) -> None:
        """Run the handshake and set up the encrypted session."""
        t = self.tracer
        hello = ch.ClientHello()
        reply = self._post("/handshake", json=hello.to_wire(t)).json()
        pinned = self.known.get(self.url)
        try:
            self.session, identity = ch.client_finish(hello, reply, pinned, t)
        except ch.ChannelError as e:
            raise ClientError(str(e)) from None
        if pinned is None:
            self.known.add(self.url, identity)
            t.step("Client: first connection, trusting and saving server identity",
                   f"fingerprint {ch.fingerprint(identity)} -> saved to {self.known.path}\n"
                   "Check it matches what the server printed at startup.")

    def request(self, header: dict, data: bytes = b"") -> tuple[dict, bytes]:
        t = self.tracer
        msg = ch.pack_message(header, data)
        if self.plaintext:
            t.step("PLAINTEXT mode: sending with NO encryption",
                   f"on the wire -> {len(msg)} bytes: {text_preview(msg, 80)}\n"
                   "Anyone on the network can read this.")
            resp = self._post("/plain", content=msg).content
        else:
            if self.session is None:
                self.connect()
            record = self.session.seal(msg, t)
            t.step("Send encrypted record",
                   f"on the wire -> {len(record)} bytes: {preview(record, 40)}\n"
                   "This is all a network sniffer can see.")
            resp_record = self._post("/secure", content=record).content
            t.step("Receive encrypted response", f"on the wire -> {len(resp_record)} bytes: {preview(resp_record, 40)}")
            try:
                resp = self.session.open(resp_record, t)
            except ch.ChannelError as e:
                raise ClientError(str(e)) from None
        try:
            rheader, rdata = ch.unpack_message(resp)
        except ch.ChannelError as e:
            raise ClientError(str(e)) from None
        if not rheader.get("ok"):
            raise ClientError(rheader.get("error", "Request failed."))
        return rheader, rdata

    # --- operations ---

    def upload(self, path: Path, name: str | None = None) -> dict:
        path = Path(path)
        if not path.is_file():
            raise ClientError(f"{path} is not a file.")
        data = path.read_bytes()
        self.tracer.step("Read file to send", f"{path} -> {len(data)} bytes: {text_preview(data)}")
        header, _ = self.request({"op": "upload", "name": name or path.name}, data)
        return header

    def download(self, name: str) -> bytes:
        _, data = self.request({"op": "download", "name": name})
        return data

    def list(self) -> list[dict]:
        header, _ = self.request({"op": "list"})
        return header["files"]

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
