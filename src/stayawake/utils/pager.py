#!/usr/bin/env python3
"""Page long human output through `$PAGER` (like git/gh), so a big report is never lost to a
terminal's finite scrollback.

A deliberate no-op — a direct write — when paging is disabled, when the text already fits the
screen, or when no pager can be launched. Paging is OPT-IN (`saw scan --pager`); by default,
and always when piped / in CI, output stays byte-for-byte plain so nothing surprises a script
or a user who didn't ask for a pager.
"""
from __future__ import annotations

import shlex
import shutil
import signal
import subprocess
import sys
from typing import TextIO

from stayawake.utils import env, onpath

_DEFAULT_PAGER = "less -R"
_SHELL_FOUND_NO_PROGRAM = 127


def _start_pager(cmd: str, *, windows: bool) -> subprocess.Popen:
    """Start the pager `cmd` reading from a pipe. Takes the command and whether this is Windows.
    Returns the running pager. On Windows the command runs without cmd.exe, by the absolute path
    found for its program, as cmd.exe would look for the program in the current folder first.
    Elsewhere it runs through the shell, as git runs a pager, with PATH already kept off the current
    folder, and a pager named by a relative path is refused. Raises OSError when it cannot start."""
    try:
        argv = shlex.split(cmd, posix=not windows)
    except ValueError as unreadable:
        raise FileNotFoundError(f"the pager {cmd!r} cannot be read: {unreadable}") from None
    if not argv:
        raise FileNotFoundError("no pager is named")
    if windows:
        argv[0] = argv[0].strip('"')
        return subprocess.Popen(onpath.resolved(argv), stdin=subprocess.PIPE, text=True)
    if "/" in argv[0] and not argv[0].startswith("/"):
        raise FileNotFoundError(f"the pager {argv[0]!r} is named from the current folder")
    return subprocess.Popen(cmd, shell=True, stdin=subprocess.PIPE, text=True)


def page(text: str, *, enabled: bool, out: TextIO | None = None) -> None:
    """Show `text` through a pager when `enabled` AND it's taller than the terminal AND a pager
    launches; otherwise write it straight to `out` (default stdout). The caller sets `enabled`
    False unless `saw scan --pager` was given (and never when piped / CI). Never raises — any
    pager failure falls back to a direct write, so output is never dropped."""
    out = out or sys.stdout
    if not text:
        return
    if not enabled:
        out.write(text)
        out.flush()
        return
    rows = shutil.get_terminal_size((80, 24)).lines
    if text.count("\n") + 1 <= rows:                     # fits on one screen → no pager
        out.write(text)
        out.flush()
        return
    cmd = env.get(env.PAGER, _DEFAULT_PAGER)
    prev = None
    try:
        prev = signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (ValueError, OSError):
        prev = None
    try:
        proc = _start_pager(cmd, windows=sys.platform == "win32")
        proc.communicate(text)
        if proc.returncode == _SHELL_FOUND_NO_PROGRAM:
            raise FileNotFoundError(f"the pager {cmd!r} was not found")
    except (OSError, BrokenPipeError):                   # no pager / it died → don't lose output
        try:
            out.write(text)
            out.flush()
        except BrokenPipeError:
            pass
    finally:
        if prev is not None:
            try:
                signal.signal(signal.SIGINT, prev)
            except (ValueError, OSError):
                pass
