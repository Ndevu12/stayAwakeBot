#!/usr/bin/env python3
"""Page long human output through `$PAGER` (like git/gh), so a big report is never lost to a
terminal's finite scrollback.

A deliberate no-op — a direct write — when paging is disabled, when the text already fits the
screen, or when no pager can be launched. saw also writes the text itself when the pager ended
without taking it. Paging is OPT-IN (`saw scan --pager`); by default,
and always when piped / in CI, output stays byte-for-byte plain so nothing surprises a script
or a user who didn't ask for a pager.
"""
from __future__ import annotations

import locale
import os
import selectors
import shlex
import shutil
import signal
import subprocess
import sys
from typing import TextIO

from stayawake.utils import env, onpath

_DEFAULT_PAGER = "less -R"
_SHELL_COULD_NOT_RUN_IT = (126, 127)
_SHELL_STATUS_OF_A_KILLED_CHILD_ABOVE = 128
_WAIT_FOR_ROOM_SECONDS = 0.05


def _start_pager(cmd: str, *, windows: bool, stdin: int = subprocess.PIPE) -> subprocess.Popen:
    """Start the pager `cmd` reading from `stdin`, a new pipe by default. Takes the command, whether
    this is Windows and the pipe's read end. Returns the running pager. On Windows the program runs
    by the absolute path found for it, without cmd.exe. Elsewhere the command runs through the shell,
    with PATH already kept off the current folder, and a PAGER that names a path runs as named.
    Raises OSError when it cannot start."""
    try:
        argv = shlex.split(cmd, posix=not windows)
    except ValueError as unreadable:
        raise FileNotFoundError(f"the pager {cmd!r} cannot be read: {unreadable}") from None
    if not argv:
        raise FileNotFoundError("no pager is named")
    if windows:
        argv[0] = argv[0].strip('"')
        return subprocess.Popen(onpath.resolved(argv), stdin=stdin, text=True)
    return subprocess.Popen(cmd, shell=True, stdin=stdin, text=True)


def _pager_took_it(returncode: int, *, went_in: int, left_unread: int) -> bool:
    """Judge whether a pager that has ended took the text, from the pipe saw read back. Takes its exit
    status, how many bytes went into its pipe and how many it left unread. Returns False when the
    pager ended by a signal, could not be run, or read none of the text. A pager that ended on its
    own after reading part of the text took it."""
    ended_by_a_signal = returncode < 0 or returncode > _SHELL_STATUS_OF_A_KILLED_CHILD_ABOVE
    return not (ended_by_a_signal or returncode in _SHELL_COULD_NOT_RUN_IT or left_unread == went_in)


def _bytes_left_unread(read_end: int) -> int:
    """Count the bytes still waiting in a pipe. Takes its read end. Returns the count. Raises
    OSError when the system cannot count them."""
    import fcntl
    import termios
    waiting = fcntl.ioctl(read_end, termios.FIONREAD, bytes(4))
    return int.from_bytes(waiting, sys.byteorder, signed=True)


def _write_while_the_pager_runs(pager: subprocess.Popen, write_end: int, data: bytes) -> int:
    """Write `data` into the pager's pipe until all of it is in or the pager has ended. Takes the
    running pager, the pipe's write end and the bytes. Returns how many bytes went in."""
    os.set_blocking(write_end, False)
    remaining = memoryview(data)
    with selectors.DefaultSelector() as room:
        room.register(write_end, selectors.EVENT_WRITE)
        while remaining:
            try:
                remaining = remaining[os.write(write_end, remaining):]
            except BlockingIOError:
                if pager.poll() is not None:
                    break
                room.select(_WAIT_FOR_ROOM_SECONDS)
            except OSError:
                break
    return len(data) - len(remaining)


def _shown_through_a_pipe_saw_reads_back(cmd: str, data: bytes) -> bool:
    """Hand `data` to the pager `cmd` through a pipe whose read end saw keeps open until the pager
    has ended. Takes the command and the encoded text. Returns whether the pager took the text.
    Raises OSError when the pager cannot start or the pipe cannot be read back."""
    read_end, write_end = os.pipe()
    try:
        pager = _start_pager(cmd, windows=False, stdin=read_end)
    except BaseException:
        os.close(read_end)
        os.close(write_end)
        raise
    try:
        went_in = _write_while_the_pager_runs(pager, write_end, data)
    finally:
        os.close(write_end)
    try:
        pager.wait()
        left_unread = _bytes_left_unread(read_end)
    finally:
        os.close(read_end)
    return _pager_took_it(pager.returncode, went_in=went_in, left_unread=left_unread)


def _shown_through_the_pagers_own_pipe(cmd: str, text: str, *, windows: bool) -> bool:
    """Hand `text` to the pager `cmd` on the pipe it is started with. Takes the command, the text and
    whether this is Windows. Returns whether the pager took the text: True when it ended with
    status 0, even when its pipe closed part way. Raises OSError when the pager cannot start."""
    pager = _start_pager(cmd, windows=windows)
    try:
        pager.stdin.write(text)
        pager.stdin.close()
    except OSError:
        try:
            pager.stdin.close()
        except OSError:
            pass
    return pager.wait() == 0


def _shown_by_the_pager(cmd: str, text: str) -> bool:
    """Hand `text` to the pager `cmd`. Takes the command and the text. Returns whether the pager
    took the text. Raises OSError when the pager cannot start."""
    if sys.platform == "win32":
        return _shown_through_the_pagers_own_pipe(cmd, text, windows=True)
    return _shown_through_a_pipe_saw_reads_back(cmd, text.encode(locale.getpreferredencoding(False)))


def page(text: str, *, enabled: bool, out: TextIO | None = None) -> None:
    """Show `text` through a pager when `enabled` AND it's taller than the terminal AND a pager
    launches; otherwise write it straight to `out` (default stdout). The caller sets `enabled`
    False unless `saw scan --pager` was given (and never when piped / CI). Never raises — a pager
    that cannot start, or that ends without taking the text, leaves saw to write it to `out`."""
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
        try:
            shown = _shown_by_the_pager(cmd, text)
        except OSError:
            shown = False
        if not shown:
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
