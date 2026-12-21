"""Educational offensive demo: how slow is cracking this vault?

This measures the attacker's throughput against the vault's *real* KDF and
contrasts it with a naive fast hash (raw SHA-256), which is what a badly built
password store might use. The point is defensive: it shows, in numbers on this
machine, why a memory-hard KDF with tuned parameters turns an "instant" offline
attack into an infeasible one.

It only ever runs against a vault the operator claims to own (``--i-own-this-vault``)
and against a wordlist the operator supplies. It does not exfiltrate anything and
never touches a network. Cracking someone else's vault without authorization is
illegal; this is a lab tool for your own vaults.

    python -m offensive.bruteforce --i-own-this-vault path/to/vault.db wordlist.txt
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Iterable, Optional

from crypto import aead, kdf
from storage.store import Store


def _guesses_per_second(derive, sample_password: str, salt: bytes, seconds: float = 1.0) -> float:
    """Measure how many derivations the current KDF allows per second."""
    n = 0
    start = time.perf_counter()
    while time.perf_counter() - start < seconds:
        derive(sample_password, salt)
        n += 1
    elapsed = time.perf_counter() - start
    return n / elapsed


def _sha256_rate(sample_password: str, salt: bytes, seconds: float = 1.0) -> float:
    import hashlib

    def derive(pw, s):
        return hashlib.sha256(s + pw.encode()).digest()

    return _guesses_per_second(derive, sample_password, salt, seconds)


def crack(vault_path: str, wordlist: Iterable[str], limit: Optional[int] = None) -> dict:
    """Try each candidate against the vault's wrapped DEK. Returns a result dict.

    A guess "wins" when unwrapping the DEK succeeds (GCM tag valid), i.e. the KEK
    derived from the candidate matches. This is exactly the work an offline
    attacker with the stolen ``vault.db`` must do per guess.
    """
    store = Store(vault_path)
    try:
        header = store.load_header()
    finally:
        store.close()
    params = kdf.params_from_dict(header.kdf_params)
    salt = header.salt
    wrapped = header.wrapped_dek

    tried = 0
    found = None
    start = time.perf_counter()
    for candidate in wordlist:
        candidate = candidate.rstrip("\n")
        tried += 1
        kek = kdf.derive_key(candidate, salt, params)
        try:
            aead.unwrap_dek(kek, wrapped)
            found = candidate
            break
        except aead.InvalidTag:
            pass
        if limit is not None and tried >= limit:
            break
    elapsed = time.perf_counter() - start
    return {
        "kdf": header.kdf_params.get("kdf"),
        "params": header.kdf_params,
        "tried": tried,
        "found": found,
        "elapsed_s": elapsed,
        "rate_guesses_per_s": tried / elapsed if elapsed > 0 else float("inf"),
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="offensive.bruteforce",
        description="Measure offline cracking cost against your OWN vault.",
    )
    p.add_argument("vault", help="path to your own vault.db")
    p.add_argument("wordlist", help="candidate passwords, one per line")
    p.add_argument(
        "--i-own-this-vault",
        action="store_true",
        help="required acknowledgement that you own this vault",
    )
    p.add_argument("--limit", type=int, default=None, help="stop after N guesses")
    args = p.parse_args(argv)

    if not args.i_own_this_vault:
        print(
            "refusing to run without --i-own-this-vault (this is a lab tool for your own vaults)",
            file=sys.stderr,
        )
        return 2

    # Show the attacker-throughput contrast first.
    store = Store(args.vault)
    try:
        header = store.load_header()
    finally:
        store.close()
    salt = header.salt
    kdf_rate = _guesses_per_second(
        lambda pw, s: kdf.derive_key(pw, s, kdf.params_from_dict(header.kdf_params)),
        "benchmark-password",
        salt,
        seconds=1.0,
    )
    sha_rate = _sha256_rate("benchmark-password", salt, seconds=0.5)

    print("=== attacker throughput (this machine) ===")
    print(f"vault KDF ({header.kdf_params.get('kdf')}): {kdf_rate:,.0f} guesses/sec")
    print(f"naive SHA-256 store:                         {sha_rate:,.0f} guesses/sec")
    if kdf_rate > 0:
        print(f"slowdown factor: {sha_rate / kdf_rate:,.0f}x harder with the real KDF")

    print("\n=== dictionary attack ===")
    with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as fh:
        result = crack(args.vault, fh, limit=args.limit)
    if result["found"] is not None:
        print(f"FOUND master password after {result['tried']} guesses: {result['found']!r}")
    else:
        print(f"not found in {result['tried']} guesses")
    print(f"rate: {result['rate_guesses_per_s']:,.1f} guesses/sec over {result['elapsed_s']:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
