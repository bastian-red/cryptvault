"""Offensive demo tests: tamper detection holds, dictionary crack finds a weak pw."""

import os

from offensive import tamper
from offensive.bruteforce import crack
from tests.helpers import FAST_ARGON2
from vault import Vault


def test_tamper_demo_detects_everything():
    assert tamper.demo() is True


def test_crack_finds_weak_master(tmp_path):
    path = os.path.join(tmp_path, "weak.db")
    Vault.create(path, "password123", params=FAST_ARGON2).close()
    wordlist = ["letmein", "qwerty", "password123", "hunter2"]
    result = crack(path, wordlist)
    assert result["found"] == "password123"
    assert result["tried"] == 3  # stops on the match


def test_crack_reports_miss(tmp_path):
    path = os.path.join(tmp_path, "strong.db")
    Vault.create(path, "Tr0ub4dor&3-not-in-list", params=FAST_ARGON2).close()
    result = crack(path, ["a", "b", "c"])
    assert result["found"] is None
    assert result["tried"] == 3
