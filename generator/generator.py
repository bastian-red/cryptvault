"""Entropy-aware password generator built on :mod:`secrets`.

Uses ``secrets.choice`` (CSPRNG) for every character, never ``random``. The
generator can guarantee at least one character from each selected class so a
policy like "needs a digit and a symbol" is always satisfied, and it can drop
visually ambiguous characters (``0O1lI`` etc.) for passwords meant to be typed.

Entropy is reported honestly: it is ``length * log2(pool_size)`` only when
characters are drawn uniformly and independently from a single pool. When class
guarantees are on, a few positions are constrained, so we report a conservative
lower bound (treat guaranteed positions as if drawn from their own class pool).
"""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass
from typing import List

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"
AMBIGUOUS = set("0OoIl1|`'\"{}[]()/\\;:.,<>")


class GeneratorError(ValueError):
    pass


@dataclass
class Policy:
    length: int = 20
    use_lower: bool = True
    use_upper: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    avoid_ambiguous: bool = False
    require_each_class: bool = True

    def pools(self) -> List[str]:
        raw = []
        if self.use_lower:
            raw.append(LOWER)
        if self.use_upper:
            raw.append(UPPER)
        if self.use_digits:
            raw.append(DIGITS)
        if self.use_symbols:
            raw.append(SYMBOLS)
        if not raw:
            raise GeneratorError("at least one character class must be enabled")
        if self.avoid_ambiguous:
            raw = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in raw]
            raw = [p for p in raw if p]
            if not raw:
                raise GeneratorError("no characters left after removing ambiguous ones")
        return raw


def generate(policy: Policy) -> str:
    """Return a password satisfying ``policy``."""
    if policy.length < 1:
        raise GeneratorError("length must be >= 1")
    pools = policy.pools()
    if policy.require_each_class and policy.length < len(pools):
        raise GeneratorError(
            f"length {policy.length} too short to include all {len(pools)} classes"
        )

    combined = "".join(pools)
    chars: List[str] = []
    if policy.require_each_class:
        # One guaranteed character from each class first.
        chars.extend(secrets.choice(pool) for pool in pools)
    while len(chars) < policy.length:
        chars.append(secrets.choice(combined))

    # Shuffle so guaranteed characters are not always at the front. Use a
    # CSPRNG Fisher-Yates, not random.shuffle.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def entropy_bits(policy: Policy) -> float:
    """Conservative entropy estimate in bits for passwords from ``policy``."""
    pools = policy.pools()
    combined_size = len(set("".join(pools)))
    if not policy.require_each_class:
        return policy.length * math.log2(combined_size)
    # Guaranteed positions draw from their own class; the rest from the union.
    bits = sum(math.log2(len(set(p))) for p in pools)
    free = policy.length - len(pools)
    bits += free * math.log2(combined_size)
    return bits


def strength_label(bits: float) -> str:
    if bits < 40:
        return "weak"
    if bits < 60:
        return "fair"
    if bits < 80:
        return "strong"
    return "very strong"
