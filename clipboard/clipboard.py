"""Best-effort clipboard copy with auto-clear, no third-party dependency.

Real password managers put the secret on the clipboard briefly and wipe it,
because anything on the clipboard is readable by every process and by clipboard
history tools. We shell out to whatever provider exists on the host
(``wl-copy`` on Wayland, ``xclip`` / ``xsel`` on X11, ``pbcopy`` on macOS,
``clip`` on Windows) and spawn a detached background clearer that overwrites the
clipboard after ``timeout`` seconds.

If no provider is found, :func:`copy` returns ``False`` so the CLI can fall back
to printing the secret with a warning instead of failing.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import List, Optional, Tuple

# provider name -> (copy_argv, paste_argv or None)
_PROVIDERS: List[Tuple[str, List[str], Optional[List[str]]]] = [
    ("wl-copy", ["wl-copy"], ["wl-paste", "-n"]),
    ("xclip", ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]),
    ("xsel", ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"]),
    ("pbcopy", ["pbcopy"], ["pbpaste"]),
    ("clip", ["clip"], None),  # Windows
]


def _find_provider():
    for name, copy_argv, paste_argv in _PROVIDERS:
        if shutil.which(copy_argv[0]):
            return name, copy_argv, paste_argv
    return None


def available() -> bool:
    return _find_provider() is not None


def copy(text: str, clear_after: float = 15.0) -> bool:
    """Copy ``text`` to the clipboard and schedule an auto-clear.

    Returns True on success, False if no clipboard provider is available.
    """
    provider = _find_provider()
    if provider is None:
        return False
    name, copy_argv, paste_argv = provider
    try:
        subprocess.run(copy_argv, input=text.encode("utf-8"), check=True)
    except (OSError, subprocess.CalledProcessError):
        return False

    if clear_after > 0:
        _schedule_clear(copy_argv, paste_argv, text, clear_after)
    return True


def _schedule_clear(copy_argv, paste_argv, secret: str, delay: float) -> None:
    """Spawn a detached process that clears the clipboard after ``delay`` s.

    It only clears if the clipboard still holds our secret, so it will not wipe
    something the user copied in the meantime.
    """
    # Build a tiny self-contained Python clearer so we do not depend on shell
    # quoting rules across providers.
    guard = ""
    if paste_argv is not None:
        guard = (
            "import subprocess;"
            f"cur=subprocess.run({paste_argv!r},capture_output=True).stdout.decode('utf-8','replace');"
            "import sys;"
            "sys.exit(0) if cur.rstrip('\\n') != SECRET else None;"
        )
    code = (
        "import time,subprocess,sys;"
        f"SECRET={secret!r};"
        f"time.sleep({float(delay)});"
        f"{guard}"
        f"subprocess.run({copy_argv!r},input=b'')"
    )
    try:
        subprocess.Popen(
            [sys.executable, "-c", code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        # Clearing is best-effort; copying already succeeded.
        pass
