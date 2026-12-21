"""Vault tests: unlock/lock, CRUD, change-master re-wrap, export/import, autolock."""

import os

import pytest

from tests.helpers import FAST_ARGON2, FAST_PBKDF2
from vault import Credential, Vault, WrongPassword
from vault.session import Session, SessionExpired
from vault.vault import VaultError


def _new_vault(tmp_path, master="masterpw", params=FAST_ARGON2):
    path = os.path.join(tmp_path, "v.db")
    return Vault.create(path, master, params=params), path


def test_create_add_get(tmp_path):
    v, _ = _new_vault(tmp_path)
    eid = v.add(
        Credential(
            id=None,
            service="example.com",
            username="alice",
            password="s3cret",
            notes="n",
            url="u",
            tags="t",
        )
    )
    got = v.get(eid)
    assert got.service == "example.com"
    assert got.password == "s3cret"
    assert got.notes == "n"
    v.close()


def test_persist_across_unlock(tmp_path):
    v, path = _new_vault(tmp_path)
    v.add(Credential(id=None, service="example.com", username="alice", password="s3cret"))
    v.close()

    v2 = Vault.open(path)
    v2.unlock("masterpw")
    creds = v2.find("example.com")
    assert len(creds) == 1
    assert creds[0].password == "s3cret"
    v2.close()


def test_wrong_password_rejected(tmp_path):
    v, path = _new_vault(tmp_path)
    v.close()
    v2 = Vault.open(path)
    with pytest.raises(WrongPassword):
        v2.unlock("not-the-password")
    v2.close()


def test_locked_vault_refuses_ops(tmp_path):
    v, path = _new_vault(tmp_path)
    v.lock()
    with pytest.raises(VaultError, match="locked"):
        v.list()
    v.close()


def test_update_and_delete(tmp_path):
    v, _ = _new_vault(tmp_path)
    eid = v.add(Credential(id=None, service="a", username="u", password="p1"))
    v.update(Credential(id=eid, service="a", username="u2", password="p2", notes="x"))
    got = v.get(eid)
    assert got.username == "u2"
    assert got.password == "p2"
    assert got.notes == "x"
    assert v.delete(eid) is True
    assert v.get(eid) is None
    v.close()


def test_change_master_rewraps(tmp_path):
    v, path = _new_vault(tmp_path)
    v.add(Credential(id=None, service="a", username="u", password="keepme"))
    v.change_master("masterpw", "newmaster", params=FAST_PBKDF2)
    v.close()

    v2 = Vault.open(path)
    with pytest.raises(WrongPassword):
        v2.unlock("masterpw")
    v2.unlock("newmaster")
    assert v2.find("a")[0].password == "keepme"
    v2.close()


def test_change_master_wrong_old_rejected(tmp_path):
    v, _ = _new_vault(tmp_path)
    with pytest.raises(WrongPassword):
        v.change_master("wrong-old", "newmaster", params=FAST_PBKDF2)
    v.close()


def test_export_import_round_trip(tmp_path):
    v, _ = _new_vault(tmp_path)
    v.add(Credential(id=None, service="a.com", username="alice", password="pa", notes="na"))
    v.add(Credential(id=None, service="b.com", username="bob", password="pb", url="ub"))
    out = os.path.join(tmp_path, "export.cryptvault")
    assert v.export_encrypted(out, "exportpass", params=FAST_ARGON2) == 2
    v.close()

    dst_path = os.path.join(tmp_path, "dst.db")
    dst = Vault.create(dst_path, "m2", params=FAST_ARGON2)
    n = dst.import_encrypted(out, "exportpass")
    assert n == 2
    services = {c.service: c for c in dst.list()}
    assert services["a.com"].password == "pa"
    assert services["b.com"].url == "ub"
    dst.close()


def test_import_wrong_passphrase_rejected(tmp_path):
    v, _ = _new_vault(tmp_path)
    v.add(Credential(id=None, service="a", username="u", password="p"))
    out = os.path.join(tmp_path, "export.cryptvault")
    v.export_encrypted(out, "right", params=FAST_ARGON2)
    with pytest.raises(WrongPassword):
        v.import_encrypted(out, "wrong")
    v.close()


def test_create_refuses_existing(tmp_path):
    v, path = _new_vault(tmp_path)
    v.close()
    with pytest.raises(VaultError, match="already exists"):
        Vault.create(path, "whatever", params=FAST_ARGON2)


# -- session / autolock ----------------------------------------------------


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_session_autolock_zeroizes():
    clock = FakeClock()
    dek = b"\x11" * 32
    s = Session(dek, idle_timeout=10.0, clock=clock)
    assert s.dek() == dek
    clock.t = 9.0
    assert s.dek() == dek  # touch refreshes deadline
    clock.t = 20.0
    with pytest.raises(SessionExpired):
        s.dek()
    assert s.locked is True


def test_session_touch_extends():
    clock = FakeClock()
    s = Session(b"\x22" * 32, idle_timeout=10.0, clock=clock)
    clock.t = 5.0
    s.touch()
    clock.t = 14.0
    assert s.expired() is False
    clock.t = 16.0
    assert s.expired() is True


def test_vault_autolock_end_to_end(tmp_path):
    clock = FakeClock()
    path = os.path.join(tmp_path, "v.db")
    v = Vault.create(path, "m", params=FAST_ARGON2, idle_timeout=10.0)
    v.add(Credential(id=None, service="a", username="u", password="p"))
    # Swap in a clock-controlled session to simulate idle time deterministically.
    v._session = Session(v._session.dek(), idle_timeout=10.0, clock=clock)
    assert v.get(1).password == "p"
    clock.t = 20.0
    with pytest.raises(SessionExpired):
        v.list()
    v.close()
