"""CLI tests: drive cli.main in-process against a temp vault.

Uses the documented testing hooks: VAULT_MASTER_PASSWORD (no getpass prompt)
and CRYPTVAULT_TEST_FAST_KDF=1 (minimal KDF cost). These keep the suite fast and
deterministic. Real use never sets either.
"""

import os

import pytest

from cli.main import main


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("VAULT_MASTER_PASSWORD", "masterpw")
    monkeypatch.setenv("CRYPTVAULT_TEST_FAST_KDF", "1")
    return os.path.join(tmp_path, "v.db")


def run(vault, *cmd):
    return main(["--vault", vault, *cmd])


def test_init_and_list_empty(env, capsys):
    assert run(env, "init") == 0
    assert run(env, "list") == 0
    assert "empty" in capsys.readouterr().out


def test_init_refuses_existing(env, capsys):
    assert run(env, "init") == 0
    assert run(env, "init") == 1
    assert "already exists" in capsys.readouterr().err


def test_add_get_flow(env, capsys):
    run(env, "init")
    assert run(env, "add", "example.com", "-u", "alice", "-p", "s3cret") == 0
    capsys.readouterr()
    assert run(env, "get", "example.com") == 0
    out = capsys.readouterr().out
    assert "alice" in out and "s3cret" in out


def test_add_generate(env, capsys):
    run(env, "init")
    assert run(env, "add", "gen.com", "-g", "--length", "24") == 0
    capsys.readouterr()
    run(env, "get", "gen.com")
    out = capsys.readouterr().out
    # The generated password line is present and 24 chars.
    line = [ln for ln in out.splitlines() if "password:" in ln][0]
    assert len(line.split("password:")[1].strip()) == 24


def test_search_and_delete(env, capsys):
    run(env, "init")
    run(env, "add", "github.com", "-p", "a")
    run(env, "add", "gitlab.com", "-p", "b")
    capsys.readouterr()
    assert run(env, "search", "git") == 0
    assert "github.com" in capsys.readouterr().out
    assert run(env, "delete", "1") == 0
    assert run(env, "delete", "999") == 1


def test_update(env, capsys):
    run(env, "init")
    run(env, "add", "a.com", "-u", "u1", "-p", "p1")
    capsys.readouterr()
    assert run(env, "update", "1", "-u", "u2", "-p", "p2") == 0
    run(env, "get", "--id", "1")
    out = capsys.readouterr().out
    assert "u2" in out and "p2" in out


def test_wrong_master_rejected(env, monkeypatch, capsys):
    run(env, "init")
    monkeypatch.setenv("VAULT_MASTER_PASSWORD", "wrong")
    with pytest.raises(SystemExit):
        run(env, "list")


def test_gen_standalone(capsys):
    assert main(["gen", "--length", "16", "--count", "3"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 3
    assert all(len(line) == 16 for line in out)


def test_export_import(env, monkeypatch, tmp_path, capsys):
    run(env, "init")
    run(env, "add", "a.com", "-u", "alice", "-p", "pa")
    monkeypatch.setenv("VAULT_EXPORT_PASSPHRASE", "exportpass")
    out_file = os.path.join(tmp_path, "dump.cryptvault")
    capsys.readouterr()
    assert run(env, "export", out_file) == 0
    assert "exported 1" in capsys.readouterr().out

    dst = os.path.join(tmp_path, "dst.db")
    assert run(dst, "init") == 0
    assert run(dst, "import", out_file) == 0
    run(dst, "get", "a.com")
    assert "pa" in capsys.readouterr().out


def test_change_master_cli(env, monkeypatch, capsys):
    run(env, "init")
    run(env, "add", "a.com", "-p", "keep")
    monkeypatch.setenv("VAULT_MASTER_PASSWORD_NEW", "newmaster")
    assert run(env, "change-master") == 0
    # Old password now fails, new one works.
    monkeypatch.setenv("VAULT_MASTER_PASSWORD", "masterpw")
    with pytest.raises(SystemExit):
        run(env, "list")
    monkeypatch.setenv("VAULT_MASTER_PASSWORD", "newmaster")
    capsys.readouterr()
    run(env, "get", "a.com")
    assert "keep" in capsys.readouterr().out
