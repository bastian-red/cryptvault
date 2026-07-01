"""Educational offensive demo: tampering is always detected.

AES-256-GCM is authenticated. Any bit flipped in a stored ciphertext, or the
wrong key, makes decryption raise ``InvalidTag`` instead of returning corrupted
plaintext. This demo encrypts a secret, flips one byte of the ciphertext, and
shows the vault refusing it. That refusal is why an attacker cannot silently
alter a stored password without the change being caught on unlock.

    python -m offensive.tamper
"""

from __future__ import annotations

import os

from crypto import aead


def demo() -> bool:
    key = aead.new_dek()
    secret = b"correct horse battery staple"
    aad = b"cryptvault/entry/1/password"
    blob = bytearray(aead.encrypt(key, secret, aad))

    print("encrypted secret, blob length:", len(blob), "bytes")
    roundtrip = aead.decrypt(key, bytes(blob), aad)
    print("clean decrypt matches original:", roundtrip == secret)

    # Flip one byte in the ciphertext region (skip the 12-byte nonce prefix).
    idx = aead.NONCE_LEN + (len(blob) - aead.NONCE_LEN) // 2
    blob[idx] ^= 0x01
    print(f"\nflipped one bit at byte {idx}. attempting decrypt...")
    try:
        aead.decrypt(key, bytes(blob), aad)
        print("!! decrypt succeeded on tampered ciphertext (this should never happen)")
        return False
    except aead.InvalidTag:
        print("rejected: InvalidTag (integrity check caught the tamper)")

    # Also show that a wrong key is rejected, not silently wrong.
    print("\nattempting decrypt with a wrong key...")
    try:
        aead.decrypt(aead.new_dek(), bytes(aead.encrypt(key, secret, aad)), aad)
        print("!! wrong key decrypted (this should never happen)")
        return False
    except aead.InvalidTag:
        print("rejected: InvalidTag (wrong key cannot read the secret)")

    # And that a mismatched AAD (swapping a blob between fields) is rejected.
    print("\nattempting to reuse a blob under a different field AAD...")
    pw_blob = aead.encrypt(key, secret, b"cryptvault/entry/1/password")
    try:
        aead.decrypt(key, pw_blob, b"cryptvault/entry/1/notes")
        print("!! blob accepted under wrong AAD (this should never happen)")
        return False
    except aead.InvalidTag:
        print("rejected: InvalidTag (AAD binds each blob to its field)")

    print("\nall tamper attempts detected.")
    return True


if __name__ == "__main__":
    ok = demo()
    raise SystemExit(0 if ok else 1)
