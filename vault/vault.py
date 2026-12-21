"""Vault orchestration: ties the crypto and storage layers together.

Responsibilities:

* ``init`` - generate salt + DEK, derive the KEK from the master password, wrap
  the DEK, and write the header.
* ``unlock`` / ``lock`` - derive the KEK, unwrap the DEK into an in-memory
  :class:`~vault.session.Session`, and drop it again.
* CRUD over entries, encrypting secret fields with the DEK. AAD binds each blob
  to ``entry_id`` + field name so ciphertexts cannot be swapped between rows.
* ``change_master`` - re-wrap the same DEK under a new KEK. Entries are never
  re-encrypted, so this is O(1) regardless of vault size.
* ``export_encrypted`` / ``import_encrypted`` - a portable, self-describing
  encrypted envelope with its own KDF/salt, independent of the source vault.

The verifier is the DEK unwrap itself: a wrong master password makes GCM raise
``InvalidTag``, surfaced here as :class:`WrongPassword`.
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from typing import List, Optional

from crypto import aead, kdf
from storage.store import Entry, Header, StorageError, Store
from vault.session import Session

SALT_LEN = 16
EXPORT_VERSION = 1
_AAD_EXPORT = b"cryptvault/export/v1"


class VaultError(Exception):
    pass


class WrongPassword(VaultError):
    pass


@dataclass
class Credential:
    """A decrypted credential as seen by the CLI / callers."""

    id: Optional[int]
    service: str
    username: str
    password: str
    notes: str = ""
    url: str = ""
    tags: str = ""
    updated_at: float = 0.0


def _field_aad(entry_id: Optional[int], field: str) -> bytes:
    # entry_id is None only for a brand-new entry; the real id is bound on the
    # follow-up update once SQLite has assigned it (see add()).
    return f"cryptvault/entry/{entry_id}/{field}".encode("utf-8")


class Vault:
    def __init__(self, store: Store):
        self._store = store
        self._session: Optional[Session] = None
        self._kdf_params = None
        self._salt: Optional[bytes] = None

    # -- construction ------------------------------------------------------

    @classmethod
    def create(cls, path: str, master: str, params=None, idle_timeout: float = 120.0) -> "Vault":
        """Initialize a new vault file and return it unlocked."""
        if Store.exists(path):
            # Refuse to clobber an existing file; the caller decides overwrites.
            existing = Store(path)
            try:
                existing.load_header()
                raise VaultError(f"vault already exists at {path}")
            except StorageError:
                pass  # empty/foreign file, safe to initialize
            finally:
                existing.close()
        params = params or kdf.Argon2idParams()
        salt = os.urandom(SALT_LEN)
        dek = aead.new_dek()
        kek = kdf.derive_key(master, salt, params)
        wrapped = aead.wrap_dek(kek, dek)
        store = Store(path)
        store.initialize(
            Header(version=1, kdf_params=params.to_dict(), salt=salt, wrapped_dek=wrapped)
        )
        v = cls(store)
        v._kdf_params = params
        v._salt = salt
        v._session = Session(dek, idle_timeout=idle_timeout)
        return v

    @classmethod
    def open(cls, path: str) -> "Vault":
        """Open an existing vault file (locked)."""
        if not Store.exists(path):
            raise VaultError(f"no vault at {path}")
        return cls(Store(path))

    # -- lock lifecycle ----------------------------------------------------

    @property
    def locked(self) -> bool:
        return self._session is None or self._session.locked

    def unlock(self, master: str, idle_timeout: float = 120.0) -> None:
        header = self._store.load_header()
        params = kdf.params_from_dict(header.kdf_params)
        kek = kdf.derive_key(master, header.salt, params)
        try:
            dek = aead.unwrap_dek(kek, header.wrapped_dek)
        except aead.InvalidTag:
            # from None: the AEAD failure carries no detail worth chaining.
            raise WrongPassword("wrong master password") from None
        self._kdf_params = params
        self._salt = header.salt
        self._session = Session(dek, idle_timeout=idle_timeout)

    def lock(self) -> None:
        if self._session is not None:
            self._session.lock()
        self._session = None

    def _dek(self) -> bytes:
        if self._session is None:
            raise VaultError("vault is locked")
        return self._session.dek()

    def close(self) -> None:
        self.lock()
        self._store.close()

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- CRUD --------------------------------------------------------------

    def add(self, cred: Credential) -> int:
        dek = self._dek()
        # Insert with a placeholder id in the AAD, then rebind to the real id so
        # the stored AAD always matches the row's primary key.
        row = Entry(
            id=None,
            service=cred.service,
            username=cred.username,
            enc_password=b"",
            enc_notes=b"",
            url=cred.url,
            tags=cred.tags,
            updated_at=time.time(),
        )
        row.enc_password = aead.encrypt(
            dek, cred.password.encode("utf-8"), _field_aad(None, "password")
        )
        row.enc_notes = aead.encrypt(dek, cred.notes.encode("utf-8"), _field_aad(None, "notes"))
        entry_id = self._store.add_entry(row)
        # Rebind AAD to the assigned id.
        row.id = entry_id
        row.enc_password = aead.encrypt(
            dek, cred.password.encode("utf-8"), _field_aad(entry_id, "password")
        )
        row.enc_notes = aead.encrypt(dek, cred.notes.encode("utf-8"), _field_aad(entry_id, "notes"))
        self._store.update_entry(row)
        return entry_id

    def get(self, entry_id: int) -> Optional[Credential]:
        dek = self._dek()
        row = self._store.get_entry(entry_id)
        if row is None:
            return None
        return self._decrypt_row(dek, row)

    def find(self, service: str) -> List[Credential]:
        dek = self._dek()
        return [self._decrypt_row(dek, r) for r in self._store.find_by_service(service)]

    def search(self, term: str) -> List[Credential]:
        dek = self._dek()
        return [self._decrypt_row(dek, r) for r in self._store.search(term)]

    def list(self) -> List[Credential]:
        dek = self._dek()
        return [self._decrypt_row(dek, r) for r in self._store.list_entries()]

    def update(self, cred: Credential) -> None:
        if cred.id is None:
            raise VaultError("update needs an entry id")
        dek = self._dek()
        row = Entry(
            id=cred.id,
            service=cred.service,
            username=cred.username,
            enc_password=aead.encrypt(
                dek, cred.password.encode("utf-8"), _field_aad(cred.id, "password")
            ),
            enc_notes=aead.encrypt(dek, cred.notes.encode("utf-8"), _field_aad(cred.id, "notes")),
            url=cred.url,
            tags=cred.tags,
            updated_at=time.time(),
        )
        self._store.update_entry(row)

    def delete(self, entry_id: int) -> bool:
        # Touch the session so a delete also refreshes autolock and requires unlock.
        self._dek()
        return self._store.delete_entry(entry_id)

    def _decrypt_row(self, dek: bytes, row: Entry) -> Credential:
        password = aead.decrypt(dek, row.enc_password, _field_aad(row.id, "password")).decode(
            "utf-8"
        )
        notes = (
            aead.decrypt(dek, row.enc_notes, _field_aad(row.id, "notes")).decode("utf-8")
            if row.enc_notes
            else ""
        )
        return Credential(
            id=row.id,
            service=row.service,
            username=row.username,
            password=password,
            notes=notes,
            url=row.url,
            tags=row.tags,
            updated_at=row.updated_at,
        )

    # -- master password change -------------------------------------------

    def change_master(self, old: str, new: str, params=None) -> None:
        """Re-wrap the DEK under a key derived from ``new``. O(1), no re-encrypt."""
        header = self._store.load_header()
        old_params = kdf.params_from_dict(header.kdf_params)
        old_kek = kdf.derive_key(old, header.salt, old_params)
        try:
            dek = aead.unwrap_dek(old_kek, header.wrapped_dek)
        except aead.InvalidTag:
            raise WrongPassword("wrong current master password") from None
        params = params or kdf.Argon2idParams()
        new_salt = os.urandom(SALT_LEN)
        new_kek = kdf.derive_key(new, new_salt, params)
        wrapped = aead.wrap_dek(new_kek, dek)
        self._store.update_header_wrap(params.to_dict(), new_salt, wrapped)
        # Refresh live session with the same DEK under the new deadline.
        self._kdf_params = params
        self._salt = new_salt
        self._session = Session(
            dek, idle_timeout=(self._session.idle_timeout if self._session else 120.0)
        )

    # -- export / import ---------------------------------------------------

    def export_encrypted(self, path: str, passphrase: str, params=None) -> int:
        """Write all credentials to a portable encrypted envelope. Returns count."""
        creds = self.list()
        records = [
            {
                "service": c.service,
                "username": c.username,
                "password": c.password,
                "notes": c.notes,
                "url": c.url,
                "tags": c.tags,
            }
            for c in creds
        ]
        plaintext = json.dumps({"records": records}).encode("utf-8")
        params = params or kdf.Argon2idParams()
        salt = os.urandom(SALT_LEN)
        key = kdf.derive_key(passphrase, salt, params)
        blob = aead.encrypt(key, plaintext, _AAD_EXPORT)
        envelope = {
            "format": "cryptvault-export",
            "version": EXPORT_VERSION,
            "kdf_params": params.to_dict(),
            "salt": base64.b64encode(salt).decode("ascii"),
            "blob": base64.b64encode(blob).decode("ascii"),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(envelope, fh, indent=2)
        return len(records)

    def import_encrypted(self, path: str, passphrase: str) -> int:
        """Decrypt an envelope and add its records to this (unlocked) vault."""
        with open(path, "r", encoding="utf-8") as fh:
            envelope = json.load(fh)
        if envelope.get("format") != "cryptvault-export":
            raise VaultError("not a cryptvault export file")
        if envelope.get("version") != EXPORT_VERSION:
            raise VaultError(f"unsupported export version: {envelope.get('version')}")
        params = kdf.params_from_dict(envelope["kdf_params"])
        salt = base64.b64decode(envelope["salt"])
        blob = base64.b64decode(envelope["blob"])
        key = kdf.derive_key(passphrase, salt, params)
        try:
            plaintext = aead.decrypt(key, blob, _AAD_EXPORT)
        except aead.InvalidTag:
            raise WrongPassword("wrong export passphrase or corrupt file") from None
        data = json.loads(plaintext.decode("utf-8"))
        count = 0
        for r in data.get("records", []):
            self.add(
                Credential(
                    id=None,
                    service=r.get("service", ""),
                    username=r.get("username", ""),
                    password=r.get("password", ""),
                    notes=r.get("notes", ""),
                    url=r.get("url", ""),
                    tags=r.get("tags", ""),
                )
            )
            count += 1
        return count
