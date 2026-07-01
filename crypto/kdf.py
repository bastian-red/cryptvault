"""Key derivation for the master password.

Two KDFs are supported and both serialize their parameters into the vault
header so any vault stays readable regardless of which one created it:

* **Argon2id** (default) - memory-hard, OWASP-recommended, resists GPU/ASIC
  cracking. Backed by ``argon2-cffi``'s low-level ``hash_secret_raw``.
* **PBKDF2-HMAC-SHA256** - standard-library fallback, dependency-free.

The derived key is always 32 bytes (a 256-bit key), used as the KEK that wraps
the vault's data-encryption key (see :mod:`crypto.aead`). Callers pass the
password as ``str`` (from ``getpass``); it is UTF-8 encoded here so the KDF sees
the same bytes everywhere.

Parameters are plain dataclasses with ``to_dict`` / ``from_dict`` so the storage
layer can persist them as JSON without importing crypto internals.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, replace
from typing import Any, Dict

from argon2.low_level import Type, hash_secret_raw

# All KDFs in this project emit a 256-bit key.
KEY_LEN = 32

KDF_ARGON2ID = "argon2id"
KDF_PBKDF2 = "pbkdf2-sha256"


class KdfError(ValueError):
    """Raised for malformed or unsupported KDF parameters."""


@dataclass(frozen=True)
class Argon2idParams:
    """Argon2id cost parameters.

    ``time_cost`` is the number of iterations, ``memory_cost`` is in kibibytes,
    ``parallelism`` is the number of lanes. Defaults follow the OWASP "second
    recommended" option (19 MiB, t=2, p=1) and are a safe floor even before
    per-host calibration.
    """

    time_cost: int = 3
    memory_cost: int = 64 * 1024  # 64 MiB
    parallelism: int = 1

    kdf_id = KDF_ARGON2ID

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kdf": KDF_ARGON2ID,
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Argon2idParams":
        try:
            return Argon2idParams(
                time_cost=int(d["time_cost"]),
                memory_cost=int(d["memory_cost"]),
                parallelism=int(d["parallelism"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise KdfError(f"bad argon2id params: {exc}") from exc


@dataclass(frozen=True)
class Pbkdf2Params:
    """PBKDF2-HMAC-SHA256 cost parameters."""

    iterations: int = 600_000

    kdf_id = KDF_PBKDF2

    def to_dict(self) -> Dict[str, Any]:
        return {"kdf": KDF_PBKDF2, "iterations": self.iterations}

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Pbkdf2Params":
        try:
            return Pbkdf2Params(iterations=int(d["iterations"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise KdfError(f"bad pbkdf2 params: {exc}") from exc


def params_from_dict(d: Dict[str, Any]):
    """Reconstruct the right params dataclass from a persisted header dict."""
    kdf = d.get("kdf")
    if kdf == KDF_ARGON2ID:
        return Argon2idParams.from_dict(d)
    if kdf == KDF_PBKDF2:
        return Pbkdf2Params.from_dict(d)
    raise KdfError(f"unsupported kdf: {kdf!r}")


def derive_key(password: str, salt: bytes, params) -> bytes:
    """Derive the 32-byte master key from ``password`` and ``salt``.

    Deterministic: the same ``(password, salt, params)`` always yields the same
    key, which is what makes it a valid verifier for the wrapped DEK.
    """
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise KdfError("salt must be at least 16 bytes")
    pw = password.encode("utf-8")

    if isinstance(params, Argon2idParams):
        return hash_secret_raw(
            secret=pw,
            salt=bytes(salt),
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    if isinstance(params, Pbkdf2Params):
        return hashlib.pbkdf2_hmac("sha256", pw, bytes(salt), params.iterations, KEY_LEN)
    raise KdfError(f"unsupported params type: {type(params).__name__}")


def _measure(password: str, salt: bytes, params) -> float:
    start = time.perf_counter()
    derive_key(password, salt, params)
    return time.perf_counter() - start


def calibrate_argon2id(
    target_seconds: float = 0.5,
    *,
    memory_cost: int = 64 * 1024,
    parallelism: int = 1,
    max_time_cost: int = 32,
) -> Argon2idParams:
    """Tune ``time_cost`` so derivation takes about ``target_seconds`` here.

    Memory is fixed (memory-hardness is the point) and ``time_cost`` is raised
    until the measured time crosses the target or ``max_time_cost`` is hit. This
    is the "make cracking as slow as the user will tolerate" step run at
    ``init``. The result is host-specific by design, so it is measured, never
    guessed.
    """
    salt = b"calibration-salt-16b"
    pw = "calibration-password"
    params = Argon2idParams(time_cost=1, memory_cost=memory_cost, parallelism=parallelism)
    for t in range(1, max_time_cost + 1):
        params = replace(params, time_cost=t)
        if _measure(pw, salt, params) >= target_seconds:
            return params
    return params


def calibrate_pbkdf2(
    target_seconds: float = 0.5,
    *,
    start_iterations: int = 100_000,
    max_iterations: int = 10_000_000,
) -> Pbkdf2Params:
    """Tune PBKDF2 iterations to about ``target_seconds`` on this host."""
    salt = b"calibration-salt-16b"
    pw = "calibration-password"
    iters = start_iterations
    while iters < max_iterations:
        if _measure(pw, salt, Pbkdf2Params(iterations=iters)) >= target_seconds:
            return Pbkdf2Params(iterations=iters)
        iters *= 2
    return Pbkdf2Params(iterations=iters)
