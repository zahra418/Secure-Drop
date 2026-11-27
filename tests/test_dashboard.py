import base64
import re

import pytest
from fastapi.testclient import TestClient

from securedrop.dashboard.app import create_dashboard_app
from securedrop.transit import server as srv

SECRET = "my very secret message 42"


def b64(s) -> str:
    return base64.b64encode(s.encode() if isinstance(s, str) else s).decode()


@pytest.fixture
def dash(tmp_path):
    server_app = srv.create_app(tmp_path / "sd")
    app = create_dashboard_app("http://testserver", tmp_path / "sd", known_hosts=tmp_path / "k.json",
                               http_factory=lambda: TestClient(server_app))
    return TestClient(app)


def hops_by_title(resp):
    assert resp.status_code == 200, resp.text
    return {h["title"]: h for h in resp.json()["hops"]}


def test_page_served(dash):
    r = dash.get("/")
    assert r.status_code == 200 and "A file's journey" in r.text


def test_full_journey(dash):
    h = hops_by_title(dash.post("/api/run", json={"name": "note.txt", "content_b64": b64(SECRET)}))
    assert list(h) == ["Your file", "Handshake", "On the network", "On the server's disk",
                       "Downloaded back", "Attacker changes one byte"]

    assert h["Your file"]["state"] == "readable"

    hs = {f["label"]: f["value"] for f in h["Handshake"]["fields"]}
    assert len(hs["Shared secret (NEVER sent)"]) > 20 and "verified" in hs["Server identity"]
    for k in ("Your → server key", "Server → you key"):
        assert re.fullmatch(r"([0-9a-f]{2} ){31}[0-9a-f]{2}", hs[k]), hs[k]

    net = h["On the network"]["compare"]
    assert SECRET in net["without"]["text"]   # sniffer could read it
    assert SECRET not in net["with"]["text"]  # but not with encryption
    assert "note.txt" not in net["with"]["text"]

    disk = h["On the server's disk"]
    assert disk["state"] == "encrypted" and SECRET not in disk["bytes"]["text"]
    assert {f["label"]: f["value"] for f in disk["fields"]}["Your text anywhere on disk?"] == "No ✓"

    back = {f["label"]: f["value"] for f in h["Downloaded back"]["fields"]}
    assert back["Content"] == SECRET and back["Identical to the original?"] == "Yes ✓"

    atk = h["Attacker changes one byte"]
    assert atk["state"] == "blocked" and "400" in atk["fields"][0]["value"]


def test_binary_file(dash):
    data = bytes(range(256)) * 4
    h = hops_by_title(dash.post("/api/run", json={"name": "blob.bin", "content_b64": b64(data)}))
    assert "binary" in h["Your file"]["fields"][2]["value"]
    assert {f["label"]: f["value"] for f in h["Downloaded back"]["fields"]}["Identical to the original?"] == "Yes ✓"


def test_runs_twice(dash):
    for _ in range(2):
        hops_by_title(dash.post("/api/run", json={"name": "a.txt", "content_b64": b64("x")}))


def test_bad_name(dash):
    r = dash.post("/api/run", json={"name": "../etc/passwd", "content_b64": b64("x")})
    assert r.status_code == 400 and "Invalid file name" in r.json()["detail"]


def test_bad_base64(dash):
    assert dash.post("/api/run", json={"name": "a.txt", "content_b64": "%%%"}).status_code == 400


def test_too_big(dash):
    r = dash.post("/api/run", json={"name": "a.txt", "content_b64": b64(b"x" * (1024 * 1024 + 1))})
    assert r.status_code == 413


def test_server_not_running(tmp_path):
    app = create_dashboard_app("http://127.0.0.1:9", tmp_path / "sd", known_hosts=tmp_path / "k.json")
    r = TestClient(app).post("/api/run", json={"name": "a.txt", "content_b64": b64("x")})
    assert r.status_code == 502 and "securedrop serve" in r.json()["detail"]


def test_disk_not_visible(tmp_path):
    server_app = srv.create_app(tmp_path / "sd")
    app = create_dashboard_app("http://testserver", tmp_path / "elsewhere", known_hosts=tmp_path / "k.json",
                               http_factory=lambda: TestClient(server_app))
    h = hops_by_title(TestClient(app).post("/api/run", json={"name": "a.txt", "content_b64": b64("x")}))
    assert h["On the server's disk"]["state"] == "unknown"
    assert not (tmp_path / "elsewhere").exists()  # must not create a keyring there
