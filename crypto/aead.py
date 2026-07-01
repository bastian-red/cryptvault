"""Authenticated encryption (AES-256-GCM) and the key-wrapping helpers.

Every secret blob in the vault is ``nonce || ciphertext || tag`` produced by
AES-256-GCM. GCM is an AEAD cipher: it fails loudly (``InvalidTag``) on any
tampering, a wrong key, or a mismatched AAD, which is exactly what we want for
integrity and for using decryption success as a password verifier.

Key hierarchy:

* A random 32-byte **DEK** (data encryption key) encrypts entry fields.
* The DEK is stored *wrapped* by the **KEK** derived from the master password
  (see :mod:`crypto.kdf`). Unwrapping is the verifier - no separate hash stored.

Nonces are a fresh 96 random bits per call (:func:`os.urandom`). At 2**32
messages the birthday bound on random 96-bit nonces is ~2**-33, far beyond any
realistic vault size, so random nonces are safe here and avoid a stateful
counter.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = ["encrypt", "decrypt", "new_dek", "wrap_dek", "unwrap_dek", "InvalidTag"]

NONCE_LEN = 12  # 96-bit GCM nonce.
DEK_LEN = 32  # 256-bit data key.

# AAD tags bind a ciphertext to its role/field so blobs cannot be swapped
# between rows or between the DEK-wrap slot and an entry field.
AAD_DEK_WRAP = b"cryptvault/dek-wrap/v1"


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt ``plaintext`` under ``key``; return ``nonce || ct || tag``."""
    if len(key) != DEK_LEN:
        raise ValueError("key must be 32 bytes")
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a ``nonce || ct || tag`` blob; raise ``InvalidTag`` on any tamper."""
    if len(key) != DEK_LEN:
        raise ValueError("key must be 32 bytes")
    if len(blob) < NONCE_LEN + 16:
        # Too short to even hold a GCM tag: treat as tampered.
        raise InvalidTag("ciphertext too short")
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def new_dek() -> bytes:
    """Generate a fresh random 32-byte data encryption key."""
    return os.urandom(DEK_LEN)


def wrap_dek(kek: bytes, dek: bytes) -> bytes:
    """Encrypt (wrap) the DEK under the KEK derived from the master password."""
    if len(dek) != DEK_LEN:
        raise ValueError("dek must be 32 bytes")
    return encrypt(kek, dek, AAD_DEK_WRAP)


def unwrap_dek(kek: bytes, wrapped: bytes) -> bytes:
    """Recover the DEK; ``InvalidTag`` here means a wrong master password."""
    return decrypt(kek, wrapped, AAD_DEK_WRAP)
