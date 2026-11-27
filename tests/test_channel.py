import pytest
from fastapi.testclient import TestClient

from securedrop.transit import channel as ch
from securedrop.transit import server as srv
from securedrop.transit.client import ClientError, SecureDropClient

URL = "http://testserver"
SECRET = b"Top secret: meet at the old bridge at 9"


def make(tmp_path, data_dir="srv", plaintext_server=False, plaintext_client=False):
    app = srv.create_app(tmp_path / data_dir, allow_plaintext=plaintext_server)
    http = TestClient(app)
    c = SecureDropClient(URL, plaintext=plaintext_client, known_hosts=tmp_path / "known.json", http=http)
    return app, http, c


def capture_wire(client):
    """Record every request body the client puts on the 'network'."""
    sent, real_post = [], client.http.post

    def post(path, **kw):
        sent.append(kw.get("content") or b"")
        resp = real_post(path, **kw)
        sent.append(resp.content)
        return resp
    client.http.post = post
    return sent


# ---------- end-to-end ----------

def test_upload_list_download(tmp_path):
    _, _, c = make(tmp_path)
    f = tmp_path / "note.txt"
    f.write_bytes(SECRET)
    assert c.upload(f)["size"] == len(SECRET)
    assert c.list() == [{"name": "note.txt", "size": len(SECRET)}]
    assert c.download("note.txt") == SECRET


def test_sniffer_sees_no_plaintext(tmp_path):
    _, _, c = make(tmp_path)
    f = tmp_path / "note.txt"
    f.write_bytes(SECRET)
    wire = capture_wire(c)
    c.upload(f)
    c.download("note.txt")
    everything = b"".join(wire)
    assert SECRET not in everything
    assert b"note.txt" not in everything  # even file names are hidden


def test_plaintext_mode_is_readable_on_the_wire(tmp_path):
    _, _, c = make(tmp_path, plaintext_server=True, plaintext_client=True)
    f = tmp_path / "note.txt"
    f.write_bytes(SECRET)
    wire = capture_wire(c)
    c.upload(f)
    assert SECRET in b"".join(wire)


def test_plaintext_disabled_by_default(tmp_path):
    _, _, c = make(tmp_path, plaintext_client=True)
    with pytest.raises(ClientError, match="404"):
        c.list()


# ---------- attacks ----------

def test_replayed_record_rejected(tmp_path):
    _, http, c = make(tmp_path)
    wire = capture_wire(c)
    c.list()
    recorded = wire[-2]  # the encrypted request
    r = http.post("/secure", content=recorded)
    assert r.status_code == 400 and "sequence" in r.json()["detail"]


def test_tampered_record_rejected(tmp_path):
    _, http, c = make(tmp_path)
    c.connect()
    record = bytearray(c.session.seal(ch.pack_message({"op": "list"})))
    record[-1] ^= 1
    r = http.post("/secure", content=bytes(record))
    assert r.status_code == 400 and "tampered" in r.json()["detail"]


def test_unknown_session_rejected(tmp_path):
    _, http, _ = make(tmp_path)
    r = http.post("/secure", content=b"\x00" * 60)
    assert r.status_code == 401


def test_impostor_server_detected(tmp_path):
    # First connect pins the real server's identity...
    _, _, c = make(tmp_path, data_dir="real")
    c.list()
    # ...then a different server (different identity key) answers at the same URL.
    _, _, c2 = make(tmp_path, data_dir="impostor")
    with pytest.raises(ClientError, match="identity changed"):
        c2.list()


def test_forged_handshake_signature_rejected():
    identity = ch.Ed25519PrivateKey.generate()
    hello = ch.ClientHello()
    reply, _ = ch.server_accept(hello.to_wire(), identity)
    reply["server_pub"] = ch.raw_pub(ch.X25519PrivateKey.generate().public_key()).hex()  # MITM swaps key
    with pytest.raises(ch.ChannelError, match="signature"):
        ch.client_finish(hello, reply, None)


def test_both_sides_derive_same_keys():
    identity = ch.Ed25519PrivateKey.generate()
    hello = ch.ClientHello()
    reply, server_s = ch.server_accept(hello.to_wire(), identity)
    client_s, _ = ch.client_finish(hello, reply, None)
    assert client_s.send_key == server_s.recv_key and client_s.recv_key == server_s.send_key
    assert client_s.send_key != client_s.recv_key
    assert server_s.open(client_s.seal(b"hi")) == b"hi"
    assert client_s.open(server_s.seal(b"yo")) == b"yo"


@pytest.mark.parametrize("bad", ["../../etc/passwd", ".hidden", "a/b", "", "x" * 200, None])
def test_bad_file_names_rejected(tmp_path, bad):
    _, _, c = make(tmp_path)
    with pytest.raises(ClientError, match="Invalid file name"):
        c.request({"op": "upload", "name": bad}, b"x")


def test_missing_file(tmp_path):
    _, _, c = make(tmp_path)
    with pytest.raises(ClientError, match="No such file"):
        c.download("nope.txt")


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"client_pub": "zz"}'])
def test_malformed_handshake(tmp_path, body):
    _, http, _ = make(tmp_path)
    assert http.post("/handshake", content=body).status_code == 400


def test_oversize_request_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(srv, "MAX_BODY", 100)
    _, http, _ = make(tmp_path)
    assert http.post("/secure", content=b"x" * 200).status_code == 413


def test_session_expiry():
    store = srv.SessionStore(ttl=-1)
    s = ch.Session(b"s" * 16, b"k" * 32, b"k" * 32, b"c2s", b"s2c")
    store.add(s)
    with pytest.raises(srv.HTTPException) as e:
        store.get(s.session_id)
    assert e.value.status_code == 401


def test_identity_persists_across_restarts(tmp_path):
    a = srv.create_app(tmp_path / "d")
    b = srv.create_app(tmp_path / "d")
    assert a.state.identity_fingerprint == b.state.identity_fingerprint
    assert oct((tmp_path / "d" / "identity.key").stat().st_mode & 0o777) == "0o600"
