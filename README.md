# cryptvault — Encrypted Password Manager (CLI)

[![CI](https://github.com/bastian-red/cryptvault/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/cryptvault/actions/workflows/ci.yml)

A local, offline password manager for the terminal. Credentials are stored in a
SQLite file, encrypted under a master password with **Argon2id** key derivation
and **AES-256-GCM** authenticated encryption. No cloud, no network, no telemetry.

> **Scope: educational, defensive + offensive.** This project is for learning
> applied cryptography and secure secret handling. Use it only on your own
> machines and vaults. The `offensive/` module (cracking-cost and tamper demos)
> is a lab tool that refuses to run without an explicit "I own this vault"
> acknowledgement. Cracking a vault you do not own is illegal.

---

## What it demonstrates

- Correct applied cryptography: memory-hard KDF, AEAD, per-field integrity, and
  a key-wrapping design that makes changing the master password O(1).
- Honest secret handling: best-effort key zeroization, idle autolock, clipboard
  auto-clear, and a threat model that states plainly what it does **not** protect.
- A measurable security posture: an eval harness that proves, in numbers on your
  machine, that offline cracking is orders of magnitude slower than a naive store.

---

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt      # runtime
# or, to run the tests too:
.venv/bin/pip install -r requirements-dev.txt
```

Runtime dependencies: [`cryptography`](https://cryptography.io) (AES-256-GCM) and
[`argon2-cffi`](https://argon2-cffi.readthedocs.io) (Argon2id). Everything else is
the Python standard library.

> **Note on `PYTHONPATH`:** if you have a ROS (or similar) environment sourced in
> your shell, it can leak site-packages and a broken pytest plugin into the venv.
> Run Python with a clean `PYTHONPATH`:
> `PYTHONPATH= .venv/bin/python cryptvault.py ...`

---

![Creating a vault, storing two generated credentials and listing them without printing any secret](assets/cli.svg)

## Usage

```bash
# Create a vault (prompts for a new master password, twice).
# --calibrate tunes Argon2id cost to ~0.5s on this machine.
python cryptvault.py init --calibrate

# Add a credential (prompted for the secret, or generate one).
python cryptvault.py add github.com -u alice --url https://github.com --tags dev
python cryptvault.py add aws.com -u root -g --length 28      # generated password

# Retrieve.
python cryptvault.py get github.com          # prints the password
python cryptvault.py get github.com --clip    # copy to clipboard, auto-clears
python cryptvault.py list                     # all entries, no secrets
python cryptvault.py search git               # by service/username/url/tags

# Edit / remove.
python cryptvault.py update 1 -u newuser -g   # rotate to a new generated password
python cryptvault.py delete 1

# Generate without storing.
python cryptvault.py gen --length 24 --count 5 --avoid-ambiguous

# Change the master password (re-wraps the data key only; entries untouched).
python cryptvault.py change-master

# Portable encrypted backup and restore (its own passphrase).
python cryptvault.py export backup.cryptvault
python cryptvault.py import backup.cryptvault

# Interactive session: unlock once, auto-locks after idle timeout.
python cryptvault.py shell --timeout 120
```

Vault location defaults to `~/.cryptvault/vault.db`; override with `--vault PATH`
or the `CRYPTVAULT_PATH` environment variable.

### Automation / testing hooks (insecure — never for real vaults)

- `VAULT_MASTER_PASSWORD` / `--password-stdin`: supply the master password without
  a prompt.
- `VAULT_EXPORT_PASSPHRASE`, `VAULT_MASTER_PASSWORD_NEW`: non-interactive export /
  master-change.
- `CRYPTVAULT_TEST_FAST_KDF=1`: minimal KDF cost so the test suite runs fast.

These put secrets in the environment or shell history. They exist only for the
test suite and scripted demos.

---

## Architecture

```
                 master password
                       │
                 ┌─────▼─────┐   Argon2id / PBKDF2   (crypto/kdf.py)
                 │    KDF     │──────────────┐
                 └───────────┘               │
                                        KEK (32 bytes)
                                             │
   random DEK ──► wrap (AES-256-GCM) ──► wrapped DEK ──► stored in header
       │                                                   (storage/store.py)
       │ AES-256-GCM per field, AAD = entry_id + field    (crypto/aead.py)
       ▼
   enc_password, enc_notes ──► entries table (SQLite)
```

| Directory     | Concern                                                              |
|---------------|---------------------------------------------------------------------|
| `crypto/`     | KDF (Argon2id/PBKDF2) and AEAD (AES-256-GCM) primitives, no I/O.     |
| `storage/`    | SQLite file: header (KDF params, salt, wrapped DEK) + encrypted rows.|
| `vault/`      | Orchestration: unlock/lock, CRUD, change-master, export/import, session. |
| `generator/`  | Entropy-aware password generator (CSPRNG).                           |
| `clipboard/`  | Best-effort clipboard copy with auto-clear (no third-party dep).     |
| `cli/`        | argparse front end + interactive `shell`.                           |
| `offensive/`  | Educational cracking-cost and tamper-detection demos (own vault).   |
| `evals/`      | Periodic security evals with pass thresholds.                       |
| `tests/`      | Gate tests (deterministic, free, < 2s).                             |

### Why this design

- **Argon2id** (default) is memory-hard, so an attacker cannot trade cheap
  parallel hardware for speed the way they can against PBKDF2 or a bare hash.
  PBKDF2-HMAC-SHA256 is offered as a dependency-free fallback. The KDF id and its
  parameters live in the vault header, so a vault stays readable no matter which
  KDF or cost created it, and `--calibrate` tunes cost to your hardware.
- **AES-256-GCM** is authenticated: any tampered ciphertext, wrong key, or
  swapped field is rejected with `InvalidTag` rather than returning corrupt data.
  Each field's AAD binds it to `entry_id + field name`, so blobs cannot be moved
  between rows or fields.
- **Key wrapping.** A random 32-byte data-encryption key (DEK) encrypts the
  fields; it is stored wrapped by the KDF-derived key-encryption key (KEK).
  Unwrapping is the password verifier — no separate hash is stored. Changing the
  master password re-wraps one key instead of re-encrypting every entry.

---

## Threat model — read this

**What cryptvault protects:** the confidentiality and integrity of your
credentials **at rest**. If someone copies your `vault.db` while it is locked,
they cannot read it or alter it undetected without the master password, and the
memory-hard KDF makes guessing the master password expensive (see the eval
numbers below).

**What it does NOT protect against:**

- **A compromised host while unlocked.** Malware, a keylogger, or a memory
  scraper running as your user can read the master password as you type it and
  the plaintext once decrypted. No local password manager can prevent this.
- **Memory disclosure.** Keys are held in `bytearray`s and zeroized on lock, but
  this is best-effort: Python may copy bytes, and the master password from
  `getpass` is an immutable `str` that cannot be wiped. Zeroization shrinks the
  window; it does not close it.
- **Plaintext metadata.** `service`, `username`, `url`, and `tags` are stored in
  cleartext so the vault is searchable. Only `password` and `notes` are
  encrypted. If your metadata is itself sensitive, this is the wrong tool.
- **A weak master password.** The KDF slows guessing, it does not stop it. Use a
  long, unique master password. The `offensive/bruteforce.py` demo shows how fast
  a weak one falls.

---

## Offensive demos (own-vault only)

```bash
# Show that tampering, wrong keys, and swapped fields are always rejected.
python -m offensive.tamper

# Measure offline cracking cost against YOUR OWN vault with YOUR wordlist.
python -m offensive.bruteforce --i-own-this-vault ~/.cryptvault/vault.db words.txt
```

The bruteforce demo prints attacker throughput against the real KDF versus a
naive SHA-256 store, then runs a dictionary attack. On a typical laptop the
memory-hard KDF is thousands of times slower to attack (see the eval below).

---

## Tests and evals

```bash
# Gate lane: deterministic, free, < 2s. Run on every change.
PYTHONPATH= .venv/bin/python -m pytest -q

# Periodic security evals: measured thresholds, exits non-zero on failure.
PYTHONPATH= .venv/bin/python evals/run_crypto.py
```

The eval harness checks four properties and writes a JSON report to
`evals/reports/crypto_eval.json`:

1. **KDF cost band** — calibrated Argon2id derivation time lands in a sane band.
2. **Attacker slowdown** — guesses/sec against the KDF vs a naive SHA-256 store.
   A representative run measured a **~624,000x** slowdown (≈3 guesses/sec vs
   ≈1.9M guesses/sec).
3. **Generator entropy** — a 1000-sample run clears an entropy-bits floor and
   exercises every character class.
4. **AEAD fuzz** — hundreds of random secrets round-trip to identity, and every
   single-byte tamper on a sample is rejected.

---

## License / disclaimer

Educational project. No warranty. You are responsible for how you use it, and for
only ever pointing the offensive tooling at vaults you own.
