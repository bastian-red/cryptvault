"""Shared test helpers: cheap KDF params so the gate suite stays under 2s."""

from crypto import kdf

# Minimal-cost Argon2id: fast enough for hundreds of derivations in the gate
# lane while still exercising the real code path. Production calibration uses
# far higher costs; the eval lane checks those.
FAST_ARGON2 = kdf.Argon2idParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)
FAST_PBKDF2 = kdf.Pbkdf2Params(iterations=1000)
