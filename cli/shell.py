"""Interactive vault session (REPL) with idle autolock.

Unlock once, then run short commands without re-typing the master password each
time. The underlying :class:`~vault.session.Session` enforces an idle timeout:
if you leave the shell idle past ``--timeout`` seconds, the next command finds
the key zeroized and re-prompts for the master password before continuing.

Commands: ``get <service>``, ``list``, ``search <term>``, ``gen [len]``,
``lock``, ``help``, ``quit``. This is intentionally a read-mostly convenience
surface; destructive edits stay on the non-interactive subcommands.
"""

from __future__ import annotations

import getpass

from generator import Policy, generate
from vault import Vault, WrongPassword
from vault.session import SessionExpired

_HELP = """commands:
  get <service>    show entries for a service (password included)
  list             list all entries (no secrets)
  search <term>    search by service/username/url/tags
  gen [length]     generate a password (default 20)
  lock             lock now (re-prompts on next command)
  help             this help
  quit / exit      leave the shell
"""


def _reunlock(v: Vault, idle_timeout: float) -> bool:
    """Prompt for the master password and unlock; return False on wrong pw."""
    print("[locked] session timed out.")
    try:
        master = getpass.getpass("Master password: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    try:
        v.unlock(master, idle_timeout=idle_timeout)
        return True
    except WrongPassword:
        print("wrong master password")
        return False


def run_shell(v: Vault, master: str, idle_timeout: float = 120.0) -> int:
    print("cryptvault shell. type 'help' for commands, 'quit' to leave.")
    while True:
        try:
            line = input("vault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        parts = line.split()
        cmd, rest = parts[0].lower(), parts[1:]

        if cmd in ("quit", "exit"):
            break
        if cmd == "help":
            print(_HELP)
            continue
        if cmd == "lock":
            v.lock()
            print("locked.")
            continue

        try:
            _dispatch(v, cmd, rest)
        except SessionExpired:
            if not _reunlock(v, idle_timeout):
                continue
            try:
                _dispatch(v, cmd, rest)
            except SessionExpired:
                print("still locked.")
    v.lock()
    return 0


def _dispatch(v: Vault, cmd, rest) -> None:
    if cmd == "list":
        creds = v.list()
        if not creds:
            print("(empty)")
            return
        for c in creds:
            user = f" ({c.username})" if c.username else ""
            print(f"#{c.id}  {c.service}{user}")
    elif cmd == "get":
        if not rest:
            print("usage: get <service>")
            return
        matches = v.find(rest[0])
        if not matches:
            print("no matching entry")
            return
        for c in matches:
            print(f"#{c.id}  {c.service}")
            if c.username:
                print(f"  username: {c.username}")
            print(f"  password: {c.password}")
    elif cmd == "search":
        if not rest:
            print("usage: search <term>")
            return
        for c in v.search(rest[0]):
            user = f" ({c.username})" if c.username else ""
            print(f"#{c.id}  {c.service}{user}")
    elif cmd == "gen":
        length = int(rest[0]) if rest else 20
        print(generate(Policy(length=length)))
    else:
        print(f"unknown command: {cmd} (try 'help')")
