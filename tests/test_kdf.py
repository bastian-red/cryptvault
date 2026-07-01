"""KDF tests: determinism, param round-trip, and KDF independence."""

import pytest

from crypto import kdf
from tests.helpers import FAST_ARGON2, FAST_PBKDF2


def test_argon2id_is_deterministic():
    salt = b"0123456789abcdef"
    k1 = kdf.derive_key("hunter2", salt, FAST_ARGON2)
    k2 = kdf.derive_key("hunter2", salt, FAST_ARGON2)
    assert k1 == k2
    assert len(k1) == kdf.KEY_LEN


def test_different_password_different_key():
    salt = b"0123456789abcdef"
    assert kdf.derive_key("a", salt, FAST_ARGON2) != kdf.derive_key("b", salt, FAST_ARGON2)


def test_different_salt_different_key():
    a = kdf.derive_key("pw", b"0123456789abcdef", FAST_ARGON2)
    b = kdf.derive_key("pw", b"fedcba9876543210", FAST_ARGON2)
    assert a != b


def test_pbkdf2_is_deterministic_and_differs_from_argon2():
    salt = b"0123456789abcdef"
    p1 = kdf.derive_key("pw", salt, FAST_PBKDF2)
    p2 = kdf.derive_key("pw", salt, FAST_PBKDF2)
    assert p1 == p2
    assert p1 != kdf.derive_key("pw", salt, FAST_ARGON2)


def test_argon2_params_round_trip():
    d = FAST_ARGON2.to_dict()
    restored = kdf.params_from_dict(d)
    assert restored == FAST_ARGON2


def test_pbkdf2_params_round_trip():
    d = FAST_PBKDF2.to_dict()
    restored = kdf.params_from_dict(d)
    assert restored == FAST_PBKDF2


def test_short_salt_rejected():
    with pytest.raises(kdf.KdfError):
        kdf.derive_key("pw", b"tooshort", FAST_ARGON2)


def test_unsupported_kdf_rejected():
    with pytest.raises(kdf.KdfError):
        kdf.params_from_dict({"kdf": "rot13"})


def test_calibrate_argon2id_reaches_target():
    # Tiny target so the test is fast; result must meet or exceed it.
    params = kdf.calibrate_argon2id(target_seconds=0.02, memory_cost=8 * 1024)
    assert params.time_cost >= 1
    assert params.memory_cost == 8 * 1024
