import pytest

from securedrop.at_rest import vault
from securedrop.cli import main
from securedrop.core import crypto_core as cc
from securedrop.core.tracer import Tracer

# Cheap Argon2 settings so tests run fast (never use these for real files).
FAST = cc.KdfParams(memory_kib=1024, iterations=1, lanes=1)
PW = "correct horse battery staple"


def test_roundtrip():
    data = b"Top secret: launch codes 1234"
    blob = vault.seal(data, PW, FAST)
    assert data not in blob
    assert vault.open_sealed(blob, PW) == data


def test_empty_plaintext_roundtrip():
    assert vault.open_sealed(vault.seal(b"", PW, FAST), PW) == b""


def test_same_input_gives_different_output():
    assert vault.seal(b"same", PW, FAST) != vault.seal(b"same", PW, FAST)


def test_wrong_password_fails():
    blob = vault.seal(b"hello", PW, FAST)
    with pytest.raises(vault.VaultError, match="Wrong password"):
        vault.open_sealed(blob, "wrong")


@pytest.mark.parametrize("where", ["ciphertext", "tag", "salt", "nonce"])
def test_tampering_detected(where):
    blob = bytearray(vault.seal(b"hello world", PW, FAST))
    idx = {
        "salt": 14,
        "nonce": 30,
        "ciphertext": vault.HEADER_LEN,
        "tag": len(blob) - 1,
    }[where]
    blob[idx] ^= 0x01
    with pytest.raises(vault.VaultError):
        vault.open_sealed(bytes(blob), PW)


def test_tampered_kdf_params_detected():
    blob = bytearray(vault.seal(b"hello", PW, FAST))
    blob[12] ^= 0x01  # change iterations: header is AAD, so this must fail
    with pytest.raises(vault.VaultError):
        vault.open_sealed(bytes(blob), PW)


def test_rejects_unsafe_params_in_header():
    hdr = vault.VaultHeader(cc.KdfParams(memory_kib=1024, iterations=1, lanes=1), b"s" * 16, b"n" * 12).pack()
    bad = bytearray(hdr + b"x" * 32)
    bad[5:9] = (10 * 1024 * 1024).to_bytes(4, "big")  # 10 GiB
    with pytest.raises(vault.VaultError, match="unsafe"):
        vault.open_sealed(bytes(bad), PW)


@pytest.mark.parametrize("blob", [b"", b"short", b"XXXX" + b"\0" * 80])
def test_rejects_non_vault(blob):
    with pytest.raises(vault.VaultError):
        vault.open_sealed(blob, PW)


def test_empty_password_rejected():
    with pytest.raises(vault.VaultError):
        vault.seal(b"x", "", FAST)


def test_file_lock_unlock(tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("meet at 9")
    locked = vault.lock_file(src, PW, params=FAST)
    assert locked.name == "notes.txt.vault"
    src.unlink()
    out = vault.unlock_file(locked, PW)
    assert out.read_text() == "meet at 9"


def test_no_overwrite_without_force(tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("x")
    vault.lock_file(src, PW, params=FAST)
    with pytest.raises(vault.VaultError, match="already exists"):
        vault.lock_file(src, PW, params=FAST)
    vault.lock_file(src, PW, params=FAST, overwrite=True)


def test_failed_unlock_writes_nothing(tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("x")
    locked = vault.lock_file(src, PW, params=FAST)
    src.unlink()
    with pytest.raises(vault.VaultError):
        vault.unlock_file(locked, "nope")
    assert not src.exists()
    assert [p.name for p in tmp_path.iterdir()] == ["a.txt.vault"]


def test_tracer_records_steps():
    t = Tracer()
    vault.open_sealed(vault.seal(b"hi", PW, FAST, t), PW, t)
    titles = [s.title for s in t.steps]
    assert any("Argon2id" in x for x in titles)
    assert any("Encrypt" in x for x in titles)
    assert any("decrypt" in x for x in titles)


def test_inspect(tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("hello")
    info = vault.inspect_file(vault.lock_file(src, PW, params=FAST))
    assert info["cipher"] == "AES-256-GCM"
    assert info["ciphertext_bytes"] == 5


def test_cli_roundtrip(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECUREDROP_PASSWORD", PW)
    src = tmp_path / "s.txt"
    src.write_text("cli works")
    assert main(["lock", str(src)]) == 0
    src.unlink()
    assert main(["unlock", str(src) + ".vault", "-v"]) == 0
    assert src.read_text() == "cli works"
    assert "AES-256-GCM" in capsys.readouterr().out


def test_cli_wrong_password(tmp_path, monkeypatch, capsys):
    src = tmp_path / "s.txt"
    src.write_text("x")
    monkeypatch.setenv("SECUREDROP_PASSWORD", PW)
    main(["lock", str(src)])
    monkeypatch.setenv("SECUREDROP_PASSWORD", "bad")
    assert main(["unlock", str(src) + ".vault", "-o", str(tmp_path / "o.txt")]) == 1
    assert "Wrong password" in capsys.readouterr().err
