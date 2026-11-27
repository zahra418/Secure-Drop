import json
import shutil

import pytest
from fastapi.testclient import TestClient

from securedrop.at_rest import storage as st
from securedrop.cli import main
from securedrop.transit import server as srv
from securedrop.transit.client import SecureDropClient

SECRET = b"Quarterly numbers: revenue up 12%"


@pytest.fixture
def store(tmp_path):
    return st.EncryptedFileStore(tmp_path / "sd")


def disk_bytes(store) -> bytes:
    return b"".join(p.read_bytes() for p in store.root.iterdir())


def test_roundtrip_and_list(store):
    store.put("report.txt", SECRET)
    store.put("empty.txt", b"")
    assert store.get("report.txt") == SECRET
    assert store.get("empty.txt") == b""
    assert store.list() == [{"name": "empty.txt", "size": 0}, {"name": "report.txt", "size": len(SECRET)}]


def test_disk_holds_no_plaintext(store):
    store.put("report.txt", SECRET)
    assert SECRET not in disk_bytes(store)


def test_each_file_gets_its_own_data_key(store):
    store.put("a.txt", SECRET)
    store.put("b.txt", SECRET)
    a, b = store.inspect("a.txt"), store.inspect("b.txt")
    assert a["wrapped_data_key"] != b["wrapped_data_key"]
    assert a["ciphertext_preview"] != b["ciphertext_preview"]
    assert a["master_key_id"] == b["master_key_id"]


def test_tampered_ciphertext_detected(store):
    store.put("a.txt", SECRET)
    p = store.root / "a.txt.sdenc"
    blob = bytearray(p.read_bytes())
    blob[-1] ^= 1
    p.write_bytes(bytes(blob))
    with pytest.raises(st.StoreError, match="tampered"):
        store.get("a.txt")


def test_renamed_file_on_disk_detected(store):
    store.put("salary.txt", b"secret")
    shutil.move(store.root / "salary.txt.sdenc", store.root / "lunch.txt.sdenc")
    with pytest.raises(st.StoreError, match="tampered"):
        store.get("lunch.txt")


def test_swapped_data_key_detected(store):
    store.put("a.txt", b"aaa")
    store.put("b.txt", b"bbb")
    pa, pb = store.root / "a.txt.sdenc", store.root / "b.txt.sdenc"
    a, b = pa.read_bytes(), pb.read_bytes()
    pa.write_bytes(b[:st.HEADER_LEN] + a[st.HEADER_LEN:])  # a's data with b's key
    with pytest.raises(st.StoreError):
        store.get("a.txt")


def test_truncated_file(store):
    store.put("a.txt", b"x")
    (store.root / "a.txt.sdenc").write_bytes(b"SDE1")
    with pytest.raises(st.StoreError, match="truncated"):
        store.get("a.txt")


def test_stolen_disk_without_keyring_is_useless(tmp_path, store):
    store.put("a.txt", SECRET)
    stolen = tmp_path / "thief"
    shutil.copytree(store.root, stolen / "store")  # data, but not the keys
    with pytest.raises(st.StoreError, match="not in the keyring"):
        st.EncryptedFileStore(stolen).get("a.txt")


def test_keyring_file_permissions(store):
    assert oct(store.keyring.path.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("bad", ["../x", ".hidden", "a/b", "", None, "x" * 200])
def test_bad_names(store, bad):
    with pytest.raises(st.StoreError, match="Invalid file name"):
        store.put(bad, b"x")


# ---------- key rotation ----------

def test_rotation_rewraps_keys_but_not_data(store):
    store.put("a.txt", SECRET)
    store.put("b.txt", b"other")
    before = {n: (store.root / f"{n}.sdenc").read_bytes() for n in ("a.txt", "b.txt")}
    old_id = store.inspect("a.txt")["master_key_id"]

    r = store.rotate_master_key()

    assert r["files_rewrapped"] == 2 and r["retired_keys"] == [old_id]
    assert store.keyring.ids() == [r["new_key_id"]]
    for n, old_blob in before.items():
        new_blob = (store.root / f"{n}.sdenc").read_bytes()
        assert new_blob[st.HEADER_LEN:] == old_blob[st.HEADER_LEN:]  # file ciphertext untouched
        assert new_blob[13:73] != old_blob[13:73]                    # wrapped key changed
        assert store.inspect(n)["master_key_id"] == r["new_key_id"]
    assert store.get("a.txt") == SECRET


def test_old_master_key_no_longer_opens_files(tmp_path, store):
    store.put("a.txt", SECRET)
    old_keyring = store.keyring.path.read_text()
    store.rotate_master_key()
    # An attacker who stole the OLD master key earlier gets nothing now.
    thief = tmp_path / "thief"
    shutil.copytree(store.root, thief / "store")
    (thief / "keys").mkdir()
    (thief / "keys" / "keyring.json").write_text(old_keyring)
    with pytest.raises(st.StoreError, match="not in the keyring"):
        st.EncryptedFileStore(thief).get("a.txt")


def test_rotation_recovers_after_crash(store):
    store.put("a.txt", b"aaa")
    store.put("b.txt", b"bbb")
    # Simulate a crash right after the new key was created, before any re-wrap.
    store.keyring.add_and_activate()
    store.put("c.txt", b"ccc")  # written with the new key meanwhile
    assert len(store.keyring.ids()) == 2
    assert store.get("a.txt") == b"aaa"  # still readable mid-rotation
    store.rotate_master_key()  # just run it again
    assert len(store.keyring.ids()) == 1
    assert [store.get(n) for n in ("a.txt", "b.txt", "c.txt")] == [b"aaa", b"bbb", b"ccc"]


def test_corrupted_keyring(store):
    store.keyring.path.write_text("{not json")
    with pytest.raises(st.StoreError, match="corrupted"):
        store.put("a.txt", b"x")


# ---------- through the server ----------

def test_upload_over_channel_is_encrypted_on_disk(tmp_path):
    app = srv.create_app(tmp_path / "sd")
    c = SecureDropClient("http://testserver", known_hosts=tmp_path / "k.json", http=TestClient(app))
    f = tmp_path / "report.txt"
    f.write_bytes(SECRET)
    c.upload(f)
    assert SECRET not in disk_bytes(app.state.store)
    assert c.list() == [{"name": "report.txt", "size": len(SECRET)}]
    assert c.download("report.txt") == SECRET


def test_legacy_plaintext_folder_reported(tmp_path):
    (tmp_path / "sd" / "files").mkdir(parents=True)
    (tmp_path / "sd" / "files" / "old.txt").write_text("x")
    assert srv.create_app(tmp_path / "sd").state.legacy_plaintext_files == ["old.txt"]


def test_cli_inspect_and_rotate(tmp_path, capsys, store):
    store.put("a.txt", SECRET)
    d = str(tmp_path / "sd")
    assert main(["store-inspect", "a.txt", "--data-dir", d]) == 0
    assert "wrapped_data_key" in capsys.readouterr().out
    assert main(["rotate-key", "--data-dir", d]) == 0
    assert "re-wrapped 1 file" in capsys.readouterr().out
    assert store.get("a.txt") == SECRET
    assert len(json.loads(store.keyring.path.read_text())["keys"]) == 1


def test_cli_without_server_data(tmp_path, capsys):
    assert main(["rotate-key", "--data-dir", str(tmp_path / "nope")]) == 1
    assert "No server data" in capsys.readouterr().err
