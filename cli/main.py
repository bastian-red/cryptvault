"""cryptvault command-line interface (argparse, standard library only).

Subcommands: ``init``, ``add``, ``get``, ``list``, ``search``, ``update``,
``delete``, ``gen``, ``change-master``, ``export``, ``import``, ``shell``.

The master password is read with ``getpass`` by default. For automation and the
test suite there is an escape hatch: the ``VAULT_MASTER_PASSWORD`` environment
variable or ``--password-stdin`` (read one line from stdin). Both are documented
as insecure and testing-only in the README; real use should let ``getpass``
prompt so the secret never lands in a shell history or process environment.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from typing import Optional

from crypto import kdf
from generator import Policy, entropy_bits, generate, strength_label
from vault import Credential, Vault, VaultError, WrongPassword

DEFAULT_TIMEOUT = 120.0


def default_vault_path() -> str:
    env = os.environ.get("CRYPTVAULT_PATH")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".cryptvault", "vault.db")


# -- master password acquisition ------------------------------------------


def read_master(args, prompt: str = "Master password: ", confirm: bool = False) -> str:
    env = os.environ.get("VAULT_MASTER_PASSWORD")
    if env is not None:
        return env
    if getattr(args, "password_stdin", False):
        line = sys.stdin.readline()
        if not line:
            raise SystemExit("no password on stdin")
        return line.rstrip("\n")
    pw = getpass.getpass(prompt)
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if pw != again:
            raise SystemExit("passwords do not match")
    return pw


def _kdf_params(args):
    # Testing/automation hook: minimal KDF cost so the test suite stays fast.
    # Documented as testing-only in the README; never set this for real vaults.
    if os.environ.get("CRYPTVAULT_TEST_FAST_KDF") == "1":
        if getattr(args, "kdf", "argon2id") == "pbkdf2":
            return kdf.Pbkdf2Params(iterations=1000)
        return kdf.Argon2idParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)
    if getattr(args, "kdf", "argon2id") == "pbkdf2":
        if getattr(args, "calibrate", False):
            return kdf.calibrate_pbkdf2(args.target_seconds)
        return kdf.Pbkdf2Params()
    if getattr(args, "calibrate", False):
        return kdf.calibrate_argon2id(args.target_seconds)
    return kdf.Argon2idParams()


# -- command handlers ------------------------------------------------------


def cmd_init(args) -> int:
    path = args.vault
    if Vault_exists(path):
        print(f"vault already exists at {path}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    master = read_master(args, "New master password: ", confirm=True)
    params = _kdf_params(args)
    v = Vault.create(path, master, params=params)
    v.close()
    print(f"initialized vault at {path} (kdf={params.to_dict()['kdf']})")
    return 0


def Vault_exists(path: str) -> bool:
    from storage.store import Store

    if not Store.exists(path):
        return False
    s = Store(path)
    try:
        s.load_header()
        return True
    except Exception:
        return False
    finally:
        s.close()


def _unlock(args) -> Vault:
    v = Vault.open(args.vault)
    master = read_master(args)
    try:
        v.unlock(master, idle_timeout=DEFAULT_TIMEOUT)
    except WrongPassword:
        v.close()
        raise SystemExit("wrong master password") from None
    return v


def cmd_add(args) -> int:
    v = _unlock(args)
    try:
        password = args.password
        if password is None:
            if args.generate:
                password = generate(Policy(length=args.length))
                print(f"generated password ({args.length} chars)")
            else:
                password = getpass.getpass("Password for entry: ")
        eid = v.add(
            Credential(
                id=None,
                service=args.service,
                username=args.username or "",
                password=password,
                notes=args.notes or "",
                url=args.url or "",
                tags=args.tags or "",
            )
        )
        print(f"added entry #{eid} for {args.service}")
        return 0
    finally:
        v.close()


def _print_cred(c: Credential, show_password: bool) -> None:
    print(f"#{c.id}  {c.service}")
    if c.username:
        print(f"  username: {c.username}")
    if c.url:
        print(f"  url:      {c.url}")
    if c.tags:
        print(f"  tags:     {c.tags}")
    if c.notes:
        print(f"  notes:    {c.notes}")
    if show_password:
        print(f"  password: {c.password}")


def cmd_get(args) -> int:
    v = _unlock(args)
    try:
        matches = []
        if args.id is not None:
            c = v.get(args.id)
            if c:
                matches = [c]
        else:
            matches = v.find(args.service)
        if not matches:
            print("no matching entry", file=sys.stderr)
            return 1
        for c in matches:
            if args.clip and len(matches) == 1:
                from clipboard import copy

                if copy(c.password, clear_after=args.clip_seconds):
                    _print_cred(c, show_password=False)
                    print(f"  password: (copied to clipboard, clears in {int(args.clip_seconds)}s)")
                else:
                    _print_cred(c, show_password=True)
                    print("  (no clipboard provider found; printed instead)", file=sys.stderr)
            else:
                _print_cred(c, show_password=not args.hide)
        return 0
    finally:
        v.close()


def cmd_list(args) -> int:
    v = _unlock(args)
    try:
        creds = v.list()
        if not creds:
            print("(vault is empty)")
            return 0
        for c in creds:
            user = f" ({c.username})" if c.username else ""
            print(f"#{c.id}  {c.service}{user}")
        print(f"\n{len(creds)} entr{'y' if len(creds) == 1 else 'ies'}")
        return 0
    finally:
        v.close()


def cmd_search(args) -> int:
    v = _unlock(args)
    try:
        creds = v.search(args.term)
        if not creds:
            print("no matches")
            return 1
        for c in creds:
            user = f" ({c.username})" if c.username else ""
            print(f"#{c.id}  {c.service}{user}")
        return 0
    finally:
        v.close()


def cmd_update(args) -> int:
    v = _unlock(args)
    try:
        existing = v.get(args.id)
        if existing is None:
            print(f"no entry #{args.id}", file=sys.stderr)
            return 1
        password = existing.password
        if args.password is not None:
            password = args.password
        elif args.generate:
            password = generate(Policy(length=args.length))
            print(f"generated new password ({args.length} chars)")
        elif args.prompt_password:
            password = getpass.getpass("New password: ")
        v.update(
            Credential(
                id=args.id,
                service=args.service or existing.service,
                username=args.username if args.username is not None else existing.username,
                password=password,
                notes=args.notes if args.notes is not None else existing.notes,
                url=args.url if args.url is not None else existing.url,
                tags=args.tags if args.tags is not None else existing.tags,
            )
        )
        print(f"updated entry #{args.id}")
        return 0
    finally:
        v.close()


def cmd_delete(args) -> int:
    v = _unlock(args)
    try:
        if v.delete(args.id):
            print(f"deleted entry #{args.id}")
            return 0
        print(f"no entry #{args.id}", file=sys.stderr)
        return 1
    finally:
        v.close()


def cmd_gen(args) -> int:
    policy = Policy(
        length=args.length,
        use_lower=not args.no_lower,
        use_upper=not args.no_upper,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        avoid_ambiguous=args.avoid_ambiguous,
    )
    for _ in range(args.count):
        pw = generate(policy)
        print(pw)
    bits = entropy_bits(policy)
    print(f"# entropy: ~{bits:.1f} bits ({strength_label(bits)})", file=sys.stderr)
    return 0


def cmd_change_master(args) -> int:
    v = Vault.open(args.vault)
    try:
        old = read_master(args, "Current master password: ")
        new = (
            read_master(args, "New master password: ", confirm=True)
            if os.environ.get("VAULT_MASTER_PASSWORD_NEW") is None
            else os.environ["VAULT_MASTER_PASSWORD_NEW"]
        )
        params = _kdf_params(args)
        v.change_master(old, new, params=params)
        print("master password changed")
        return 0
    except WrongPassword:
        print("wrong current master password", file=sys.stderr)
        return 1
    finally:
        v.close()


def cmd_export(args) -> int:
    v = _unlock(args)
    try:
        passphrase = os.environ.get("VAULT_EXPORT_PASSPHRASE")
        if passphrase is None:
            passphrase = getpass.getpass("Export passphrase: ")
            again = getpass.getpass("Confirm export passphrase: ")
            if passphrase != again:
                print("passphrases do not match", file=sys.stderr)
                return 1
        n = v.export_encrypted(args.out, passphrase)
        print(f"exported {n} entr{'y' if n == 1 else 'ies'} to {args.out}")
        return 0
    finally:
        v.close()


def cmd_import(args) -> int:
    v = _unlock(args)
    try:
        passphrase = os.environ.get("VAULT_EXPORT_PASSPHRASE")
        if passphrase is None:
            passphrase = getpass.getpass("Export passphrase: ")
        try:
            n = v.import_encrypted(args.infile, passphrase)
        except WrongPassword:
            print("wrong export passphrase or corrupt file", file=sys.stderr)
            return 1
        print(f"imported {n} entr{'y' if n == 1 else 'ies'} from {args.infile}")
        return 0
    finally:
        v.close()


def cmd_shell(args) -> int:
    from cli.shell import run_shell

    v = Vault.open(args.vault)
    master = read_master(args)
    try:
        v.unlock(master, idle_timeout=args.timeout)
    except WrongPassword:
        v.close()
        print("wrong master password", file=sys.stderr)
        return 1
    try:
        return run_shell(v, master, idle_timeout=args.timeout)
    finally:
        v.close()


# -- argument parser -------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cryptvault",
        description="Encrypted password manager (CLI). Educational, defensive + offensive.",
    )
    p.add_argument(
        "--vault",
        default=default_vault_path(),
        help="path to the vault file (default: ~/.cryptvault/vault.db or $CRYPTVAULT_PATH)",
    )
    p.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the master password from stdin (automation/testing only)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def add_kdf_flags(sp):
        sp.add_argument("--kdf", choices=["argon2id", "pbkdf2"], default="argon2id")
        sp.add_argument(
            "--calibrate",
            action="store_true",
            help="tune KDF cost to --target-seconds on this host",
        )
        sp.add_argument("--target-seconds", type=float, default=0.5)

    sp = sub.add_parser("init", help="create a new vault")
    add_kdf_flags(sp)
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("add", help="add a credential")
    sp.add_argument("service")
    sp.add_argument("-u", "--username")
    sp.add_argument("-p", "--password", help="password (omit to be prompted or use -g)")
    sp.add_argument("-g", "--generate", action="store_true", help="generate the password")
    sp.add_argument("--length", type=int, default=20)
    sp.add_argument("--url")
    sp.add_argument("--notes")
    sp.add_argument("--tags")
    sp.set_defaults(func=cmd_add)

    sp = sub.add_parser("get", help="retrieve a credential")
    sp.add_argument("service", nargs="?", default=None)
    sp.add_argument("--id", type=int, help="get by entry id instead of service")
    sp.add_argument("--clip", action="store_true", help="copy password to clipboard")
    sp.add_argument("--clip-seconds", type=float, default=15.0)
    sp.add_argument("--hide", action="store_true", help="do not print the password")
    sp.set_defaults(func=cmd_get)

    sp = sub.add_parser("list", help="list all entries (no secrets)")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("search", help="search entries by service/username/url/tags")
    sp.add_argument("term")
    sp.set_defaults(func=cmd_search)

    sp = sub.add_parser("update", help="update a credential")
    sp.add_argument("id", type=int)
    sp.add_argument("--service")
    sp.add_argument("-u", "--username")
    sp.add_argument("-p", "--password")
    sp.add_argument("--prompt-password", action="store_true")
    sp.add_argument("-g", "--generate", action="store_true")
    sp.add_argument("--length", type=int, default=20)
    sp.add_argument("--url")
    sp.add_argument("--notes")
    sp.add_argument("--tags")
    sp.set_defaults(func=cmd_update)

    sp = sub.add_parser("delete", help="delete a credential")
    sp.add_argument("id", type=int)
    sp.set_defaults(func=cmd_delete)

    sp = sub.add_parser("gen", help="generate password(s) without storing")
    sp.add_argument("--length", type=int, default=20)
    sp.add_argument("--count", type=int, default=1)
    sp.add_argument("--no-lower", action="store_true")
    sp.add_argument("--no-upper", action="store_true")
    sp.add_argument("--no-digits", action="store_true")
    sp.add_argument("--no-symbols", action="store_true")
    sp.add_argument("--avoid-ambiguous", action="store_true")
    sp.set_defaults(func=cmd_gen)

    sp = sub.add_parser("change-master", help="change the master password")
    add_kdf_flags(sp)
    sp.set_defaults(func=cmd_change_master)

    sp = sub.add_parser("export", help="export to an encrypted envelope")
    sp.add_argument("out")
    sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("import", help="import from an encrypted envelope")
    sp.add_argument("infile")
    sp.set_defaults(func=cmd_import)

    sp = sub.add_parser("shell", help="interactive session with idle autolock")
    sp.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="idle seconds before autolock (default 120)",
    )
    sp.set_defaults(func=cmd_shell)

    return p


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except VaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
