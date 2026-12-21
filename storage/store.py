"""SQLite persistence for the vault: a header row plus encrypted entry rows.

This layer knows nothing about cryptography beyond storing opaque bytes. It
holds:

* ``meta`` - a single-row header: format version, KDF id + params (JSON), the
  KDF salt, and the wrapped DEK. This is everything needed to turn a master
  password back into the DEK.
* ``entries`` - one row per credential. ``service`` and ``username`` are stored
  in cleartext so the vault is searchable while locked-at-rest is not the threat
  model here (see the README threat model); ``enc_password`` and ``enc_notes``
  hold AEAD blobs from :mod:`crypto.aead`.

All SQL uses bound parameters. No f-strings or ``%`` into query text.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import List, Optional

FORMAT_VERSION = 1


class StorageError(Exception):
    """Raised for missing/corrupt vault files or header problems."""


@dataclass
class Header:
    version: int
    kdf_params: dict
    salt: bytes
    wrapped_dek: bytes


@dataclass
class Entry:
    id: Optional[int]
    service: str
    username: str
    enc_password: bytes
    enc_notes: bytes
    url: str
    tags: str
    updated_at: float


class Store:
    """Thin wrapper over a SQLite connection for one vault file."""

    def __init__(self, path: str):
        self.path = path
        self._conn = sqlite3.connect(path)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")

    # -- lifecycle ---------------------------------------------------------

    @staticmethod
    def exists(path: str) -> bool:
        return os.path.exists(path)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- schema ------------------------------------------------------------

    def _create_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                id           INTEGER PRIMARY KEY CHECK (id = 1),
                version      INTEGER NOT NULL,
                kdf_params   TEXT    NOT NULL,
                salt         BLOB    NOT NULL,
                wrapped_dek  BLOB    NOT NULL,
                created_at   REAL    NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                service      TEXT    NOT NULL,
                username     TEXT    NOT NULL DEFAULT '',
                enc_password BLOB    NOT NULL,
                enc_notes    BLOB    NOT NULL DEFAULT x'',
                url          TEXT    NOT NULL DEFAULT '',
                tags         TEXT    NOT NULL DEFAULT '',
                updated_at   REAL    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_entries_service ON entries(service);
            """
        )
        self._conn.commit()

    def initialize(self, header: Header) -> None:
        """Create the schema and write the header. Refuses if already inited."""
        self._create_schema()
        row = self._conn.execute("SELECT 1 FROM meta WHERE id = 1").fetchone()
        if row is not None:
            raise StorageError("vault already initialized")
        self._conn.execute(
            "INSERT INTO meta (id, version, kdf_params, salt, wrapped_dek, created_at) "
            "VALUES (1, ?, ?, ?, ?, ?)",
            (
                header.version,
                json.dumps(header.kdf_params),
                header.salt,
                header.wrapped_dek,
                time.time(),
            ),
        )
        self._conn.commit()

    def load_header(self) -> Header:
        self._create_schema()
        row = self._conn.execute(
            "SELECT version, kdf_params, salt, wrapped_dek FROM meta WHERE id = 1"
        ).fetchone()
        if row is None:
            raise StorageError("vault is not initialized")
        version, kdf_json, salt, wrapped = row
        if version != FORMAT_VERSION:
            raise StorageError(f"unsupported vault version: {version}")
        return Header(
            version=version,
            kdf_params=json.loads(kdf_json),
            salt=bytes(salt),
            wrapped_dek=bytes(wrapped),
        )

    def update_header_wrap(self, kdf_params: dict, salt: bytes, wrapped_dek: bytes) -> None:
        """Rewrite the KDF params, salt, and wrapped DEK (master-password change)."""
        cur = self._conn.execute(
            "UPDATE meta SET kdf_params = ?, salt = ?, wrapped_dek = ? WHERE id = 1",
            (json.dumps(kdf_params), salt, wrapped_dek),
        )
        if cur.rowcount != 1:
            raise StorageError("vault is not initialized")
        self._conn.commit()

    # -- entries CRUD ------------------------------------------------------

    def add_entry(self, e: Entry) -> int:
        cur = self._conn.execute(
            "INSERT INTO entries (service, username, enc_password, enc_notes, url, tags, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (e.service, e.username, e.enc_password, e.enc_notes, e.url, e.tags, e.updated_at),
        )
        self._conn.commit()
        assert cur.lastrowid is not None  # set by every successful INSERT
        return cur.lastrowid

    def get_entry(self, entry_id: int) -> Optional[Entry]:
        row = self._conn.execute(
            "SELECT id, service, username, enc_password, enc_notes, url, tags, updated_at "
            "FROM entries WHERE id = ?",
            (entry_id,),
        ).fetchone()
        return self._row_to_entry(row) if row else None

    def find_by_service(self, service: str) -> List[Entry]:
        rows = self._conn.execute(
            "SELECT id, service, username, enc_password, enc_notes, url, tags, updated_at "
            "FROM entries WHERE service = ? ORDER BY id",
            (service,),
        ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def search(self, term: str) -> List[Entry]:
        like = f"%{term}%"
        rows = self._conn.execute(
            "SELECT id, service, username, enc_password, enc_notes, url, tags, updated_at "
            "FROM entries WHERE service LIKE ? OR username LIKE ? OR url LIKE ? OR tags LIKE ? "
            "ORDER BY service, id",
            (like, like, like, like),
        ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def list_entries(self) -> List[Entry]:
        rows = self._conn.execute(
            "SELECT id, service, username, enc_password, enc_notes, url, tags, updated_at "
            "FROM entries ORDER BY service, id"
        ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def update_entry(self, e: Entry) -> None:
        if e.id is None:
            raise StorageError("cannot update an entry without an id")
        cur = self._conn.execute(
            "UPDATE entries SET service = ?, username = ?, enc_password = ?, enc_notes = ?, "
            "url = ?, tags = ?, updated_at = ? WHERE id = ?",
            (e.service, e.username, e.enc_password, e.enc_notes, e.url, e.tags, e.updated_at, e.id),
        )
        if cur.rowcount != 1:
            raise StorageError(f"no entry with id {e.id}")
        self._conn.commit()

    def delete_entry(self, entry_id: int) -> bool:
        cur = self._conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        self._conn.commit()
        return cur.rowcount == 1

    @staticmethod
    def _row_to_entry(row) -> Entry:
        return Entry(
            id=row[0],
            service=row[1],
            username=row[2],
            enc_password=bytes(row[3]),
            enc_notes=bytes(row[4]),
            url=row[5],
            tags=row[6],
            updated_at=row[7],
        )
