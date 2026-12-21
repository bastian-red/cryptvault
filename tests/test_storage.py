"""Storage tests: idempotent init, header round-trip, entry CRUD."""

import os

import pytest

from storage.store import Entry, Header, StorageError, Store


def _header():
    return Header(
        version=1,
        kdf_params={"kdf": "argon2id", "time_cost": 1, "memory_cost": 8192, "parallelism": 1},
        salt=b"0123456789abcdef",
        wrapped_dek=b"wrapped-bytes",
    )


def _entry(service="example.com"):
    return Entry(
        id=None,
        service=service,
        username="alice",
        enc_password=b"encpw",
        enc_notes=b"encnotes",
        url="https://example.com",
        tags="web",
        updated_at=1.0,
    )


def test_initialize_and_load_header(tmp_path):
    path = os.path.join(tmp_path, "v.db")
    with Store(path) as s:
        s.initialize(_header())
        h = s.load_header()
    assert h.salt == b"0123456789abcdef"
    assert h.kdf_params["kdf"] == "argon2id"
    assert h.wrapped_dek == b"wrapped-bytes"


def test_double_initialize_rejected(tmp_path):
    path = os.path.join(tmp_path, "v.db")
    with Store(path) as s:
        s.initialize(_header())
        with pytest.raises(StorageError):
            s.initialize(_header())


def test_load_header_before_init_fails(tmp_path):
    with Store(os.path.join(tmp_path, "v.db")) as s:
        with pytest.raises(StorageError):
            s.load_header()


def test_entry_crud(tmp_path):
    path = os.path.join(tmp_path, "v.db")
    with Store(path) as s:
        s.initialize(_header())
        eid = s.add_entry(_entry())
        got = s.get_entry(eid)
        assert got.service == "example.com"
        assert got.enc_password == b"encpw"

        got.username = "bob"
        s.update_entry(got)
        assert s.get_entry(eid).username == "bob"

        assert s.delete_entry(eid) is True
        assert s.get_entry(eid) is None
        assert s.delete_entry(eid) is False


def test_search_and_list(tmp_path):
    path = os.path.join(tmp_path, "v.db")
    with Store(path) as s:
        s.initialize(_header())
        s.add_entry(_entry("github.com"))
        s.add_entry(_entry("gitlab.com"))
        s.add_entry(_entry("example.com"))
        assert len(s.list_entries()) == 3
        assert {e.service for e in s.search("git")} == {"github.com", "gitlab.com"}
        assert len(s.find_by_service("example.com")) == 1


def test_update_header_wrap(tmp_path):
    path = os.path.join(tmp_path, "v.db")
    with Store(path) as s:
        s.initialize(_header())
        s.update_header_wrap(
            {"kdf": "pbkdf2-sha256", "iterations": 1000}, b"newsalt---------", b"new-wrapped"
        )
        h = s.load_header()
    assert h.kdf_params["kdf"] == "pbkdf2-sha256"
    assert h.wrapped_dek == b"new-wrapped"
