"""AEAD tests: round-trip, tamper rejection, nonce uniqueness, AAD binding."""

import pytest

from crypto import aead


def test_round_trip():
    key = aead.new_dek()
    blob = aead.encrypt(key, b"secret", b"aad")
    assert aead.decrypt(key, blob, b"aad") == b"secret"


def test_tamper_every_byte_rejected():
    key = aead.new_dek()
    blob = bytearray(aead.encrypt(key, b"secret data here", b"aad"))
    for i in range(len(blob)):
        mutated = bytearray(blob)
        mutated[i] ^= 0x01
        with pytest.raises(aead.InvalidTag):
            aead.decrypt(key, bytes(mutated), b"aad")


def test_wrong_key_rejected():
    blob = aead.encrypt(aead.new_dek(), b"secret", b"aad")
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(aead.new_dek(), blob, b"aad")


def test_wrong_aad_rejected():
    key = aead.new_dek()
    blob = aead.encrypt(key, b"secret", b"field-a")
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(key, blob, b"field-b")


def test_nonce_unique_across_calls():
    key = aead.new_dek()
    nonces = {aead.encrypt(key, b"x", b"")[: aead.NONCE_LEN] for _ in range(2000)}
    assert len(nonces) == 2000


def test_short_blob_rejected():
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(aead.new_dek(), b"tiny", b"")


def test_key_wrap_round_trip():
    kek = aead.new_dek()
    dek = aead.new_dek()
    wrapped = aead.wrap_dek(kek, dek)
    assert aead.unwrap_dek(kek, wrapped) == dek


def test_unwrap_wrong_kek_rejected():
    dek = aead.new_dek()
    wrapped = aead.wrap_dek(aead.new_dek(), dek)
    with pytest.raises(aead.InvalidTag):
        aead.unwrap_dek(aead.new_dek(), wrapped)


def test_bad_key_length_rejected():
    with pytest.raises(ValueError):
        aead.encrypt(b"short", b"x", b"")
