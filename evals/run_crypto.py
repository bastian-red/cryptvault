#!/usr/bin/env python3
"""Periodic eval: does cryptvault's security still hold up, in numbers?

This is the slower "quality" lane, separate from the free gate tests. It measures
four properties against thresholds and exits non-zero if any fails, so it can run
before ship and nightly:

1. **KDF cost band** - calibrated Argon2id derivation time falls in a sane band.
   Too fast means weak against offline cracking; absurdly slow means unusable.
2. **Attacker slowdown** - guesses/sec against the real KDF vs a naive SHA-256
   store. Asserts the memory-hard KDF is orders of magnitude slower to attack.
3. **Generator entropy** - a large sample of generated passwords clears an
   entropy-bits floor and actually exercises every character class.
4. **AEAD fuzz** - many random secrets round-trip to identity, and every
   single-byte tamper on a sample is rejected (integrity never silently fails).

    python evals/run_crypto.py [--kdf-target 0.5] [--min-slowdown 500]
                               [--min-entropy 110] [--fuzz 500]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import aead, kdf
from generator import Policy, entropy_bits, generate

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")


def _time_derive(params, salt, pw="benchmark-password", rounds=3) -> float:
    best = float("inf")
    for _ in range(rounds):
        start = time.perf_counter()
        kdf.derive_key(pw, salt, params)
        best = min(best, time.perf_counter() - start)
    return best


def eval_kdf_band(target: float, lo_frac: float, hi_frac: float) -> dict:
    params = kdf.calibrate_argon2id(target_seconds=target)
    salt = b"eval-salt-16bytes!"
    measured = _time_derive(params, salt)
    lo, hi = target * lo_frac, target * hi_frac
    return {
        "name": "kdf_cost_band",
        "params": params.to_dict(),
        "measured_s": measured,
        "band_s": [lo, hi],
        "passed": lo <= measured <= hi,
    }


def eval_attacker_slowdown(min_slowdown: float, kdf_params: dict) -> dict:
    salt = b"eval-salt-16bytes!"
    params = kdf.params_from_dict(kdf_params)

    # Real KDF throughput.
    t0 = time.perf_counter()
    n = 0
    while time.perf_counter() - t0 < 1.0:
        kdf.derive_key("guess", salt, params)
        n += 1
    kdf_rate = n / (time.perf_counter() - t0)

    # Naive SHA-256 store throughput.
    t0 = time.perf_counter()
    m = 0
    while time.perf_counter() - t0 < 0.3:
        hashlib.sha256(salt + b"guess").digest()
        m += 1
    sha_rate = m / (time.perf_counter() - t0)

    slowdown = sha_rate / kdf_rate if kdf_rate else float("inf")
    return {
        "name": "attacker_slowdown",
        "kdf_guesses_per_s": kdf_rate,
        "sha256_guesses_per_s": sha_rate,
        "slowdown_factor": slowdown,
        "min_slowdown": min_slowdown,
        "passed": slowdown >= min_slowdown,
    }


def eval_generator_entropy(min_entropy: float, sample: int) -> dict:
    policy = Policy(length=20)
    bits = entropy_bits(policy)
    seen_classes = {"lower": 0, "upper": 0, "digit": 0, "symbol": 0}
    for _ in range(sample):
        pw = generate(policy)
        if any(c.islower() for c in pw):
            seen_classes["lower"] += 1
        if any(c.isupper() for c in pw):
            seen_classes["upper"] += 1
        if any(c.isdigit() for c in pw):
            seen_classes["digit"] += 1
        if any(not c.isalnum() for c in pw):
            seen_classes["symbol"] += 1
    all_classes_every_time = all(v == sample for v in seen_classes.values())
    return {
        "name": "generator_entropy",
        "entropy_bits": bits,
        "min_entropy": min_entropy,
        "sample": sample,
        "class_coverage": seen_classes,
        "passed": bits >= min_entropy and all_classes_every_time,
    }


def eval_aead_fuzz(n: int) -> dict:
    key = aead.new_dek()
    round_trips_ok = 0
    for i in range(n):
        pt = os.urandom(1 + (i % 200))
        aad = f"field/{i}".encode()
        if aead.decrypt(key, aead.encrypt(key, pt, aad), aad) == pt:
            round_trips_ok += 1

    # Tamper every byte of a representative sample; all must be rejected.
    tamper_checked = 0
    tamper_rejected = 0
    for _ in range(min(n, 50)):
        blob = bytearray(aead.encrypt(key, b"secret-payload", b"aad"))
        for j in range(len(blob)):
            m = bytearray(blob)
            m[j] ^= 0x01
            tamper_checked += 1
            try:
                aead.decrypt(key, bytes(m), b"aad")
            except aead.InvalidTag:
                tamper_rejected += 1
    return {
        "name": "aead_fuzz",
        "round_trips": n,
        "round_trips_ok": round_trips_ok,
        "tamper_checked": tamper_checked,
        "tamper_rejected": tamper_rejected,
        "passed": round_trips_ok == n and tamper_rejected == tamper_checked,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="cryptvault security evals")
    p.add_argument(
        "--kdf-target",
        type=float,
        default=0.3,
        help="calibration target seconds for the KDF band check",
    )
    p.add_argument("--band-lo", type=float, default=0.5, help="lower band as fraction of target")
    p.add_argument("--band-hi", type=float, default=3.0, help="upper band as fraction of target")
    p.add_argument("--min-slowdown", type=float, default=500.0)
    p.add_argument("--min-entropy", type=float, default=110.0)
    p.add_argument("--fuzz", type=int, default=500)
    args = p.parse_args(argv)

    results = []
    band = eval_kdf_band(args.kdf_target, args.band_lo, args.band_hi)
    results.append(band)
    results.append(eval_attacker_slowdown(args.min_slowdown, band["params"]))
    results.append(eval_generator_entropy(args.min_entropy, sample=1000))
    results.append(eval_aead_fuzz(args.fuzz))

    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_path = os.path.join(REPORTS_DIR, "crypto_eval.json")
    report = {
        "timestamp": time.time(),
        "results": results,
        "passed": all(r["passed"] for r in results),
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print("=== cryptvault security evals ===")
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        print(f"[{status}] {r['name']}")
        for k, v in r.items():
            if k in ("name", "passed"):
                continue
            print(f"        {k}: {v}")
    print(f"\nreport: {report_path}")
    if report["passed"]:
        print("ALL EVALS PASSED")
        return 0
    print("SOME EVALS FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
