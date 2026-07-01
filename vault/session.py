"""In-memory unlocked session: holds the DEK and drives idle autolock.

The DEK lives in a ``bytearray`` so :meth:`Session.lock` can overwrite it in
place. This is best-effort key hygiene, not a guarantee: Python may have copied
the bytes elsewhere and the master-password ``str`` from ``getpass`` is
immutable and cannot be wiped. That honest limitation is documented in the
README threat model. The point of zeroizing is to shrink the window where a
memory dump yields the live key, not to make it impossible.

Autolock is time-based: every operation calls :meth:`touch`, and the CLI shell
checks :meth:`expired` before each command, locking when the idle deadline
passes.
"""

from __future__ import annotations

import time
from typing import Optional


class SessionExpired(Exception):
    """Raised when an operation is attempted on a locked/expired session."""


class Session:
    def __init__(self, dek: bytes, idle_timeout: float = 120.0,
                 clock=time.monotonic):
        # Copy into a mutable buffer we control so we can zeroize on lock.
        self._dek: Optional[bytearray] = bytearray(dek)
        self.idle_timeout = idle_timeout
        self._clock = clock
        self._deadline = self._clock() + idle_timeout

    @property
    def locked(self) -> bool:
        return self._dek is None

    def expired(self) -> bool:
        """True once the idle timeout has passed (or the session is locked)."""
        if self._dek is None:
            return True
        return self._clock() >= self._deadline

    def touch(self) -> None:
        """Reset the idle deadline. Call on every successful operation."""
        if self._dek is None:
            raise SessionExpired("session is locked")
        self._deadline = self._clock() + self.idle_timeout

    def dek(self) -> bytes:
        """Return the live DEK, refreshing the idle deadline.

        Raises :class:`SessionExpired` if locked or the timeout has lapsed, so
        callers cannot use a stale key past autolock.
        """
        if self._dek is None or self.expired():
            self.lock()
            raise SessionExpired("session locked (idle timeout)")
        self.touch()
        return bytes(self._dek)

    def lock(self) -> None:
        """Zeroize and drop the DEK. Idempotent."""
        if self._dek is not None:
            for i in range(len(self._dek)):
                self._dek[i] = 0
            self._dek = None
