#!/usr/bin/env python3
"""Find a program on PATH without ever looking in the current folder.

`shutil.which` searches the current folder first on Windows, even when it is given a PATH of its own,
and an empty or relative PATH entry means the current folder on every system. saw usually runs inside
a repository it does not trust, so a program found that way could be one the repository planted.
"""
from __future__ import annotations

import errno
import os
import sys
from typing import Callable

_DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD"


def program_on_path(name: str) -> str | None:
    """Find the program `name` in an absolute folder on PATH. Returns its path, or None."""
    return find_program(name, os.environ.get("PATH", os.defpath), windows=sys.platform == "win32",
                        pathext=os.environ.get("PATHEXT", _DEFAULT_PATHEXT), runnable=_runnable)


def resolved(argv: list[str]) -> list[str]:
    """`argv` with its program named by the absolute path `program_on_path` finds, so the system
    never searches for it again (Windows would look in the current folder first). Raises
    FileNotFoundError when it is not found, as starting a missing program does."""
    program = program_on_path(argv[0]) if argv else None
    if program is None:
        raise FileNotFoundError(errno.ENOENT, "not found in an absolute PATH folder", argv[0] if argv else "")
    return [program, *argv[1:]]


def find_program(name: str, path: str, *, windows: bool, pathext: str,
                 runnable: Callable[[str], bool]) -> str | None:
    """Find `name` in the absolute folders of `path`. Takes PATH's value, whether the rules are
    Windows', PATHEXT's value, and the test for a runnable file. Returns the first match, or None.
    A name that holds a folder is not looked up: an absolute one is checked as it stands, and a
    relative one is refused, as the current folder would decide what it names."""
    if not name:
        return None
    if "/" in name or (windows and "\\" in name):
        if not _is_absolute(name, windows):
            return None
        return next((candidate for candidate in _names(name, windows, pathext) if runnable(candidate)), None)
    separator = ";" if windows else ":"
    for entry in path.split(separator):
        folder = search_folder(entry, windows=windows)
        if folder is None:
            continue
        for candidate_name in _names(name, windows, pathext):
            if windows:
                candidate = folder.rstrip("\\/") + "\\" + candidate_name
            else:
                candidate = os.path.join(folder, candidate_name)
            if runnable(candidate):
                return candidate
    return None


def search_folder(entry: str, *, windows: bool) -> str | None:
    """Read one PATH entry the way the lookup does. Takes the entry and whether the rules are
    Windows'. Returns the folder it names from any current folder, or None when it is empty or
    relative."""
    folder = entry.strip('"') if windows else entry
    return folder if _is_absolute(folder, windows) else None


def _is_absolute(folder: str, windows: bool) -> bool:
    """Tell whether `folder` names the same place from any current folder."""
    if not folder:
        return False
    if windows:
        drive_rooted = len(folder) >= 3 and folder[0].isalpha() and folder[1] == ":" and folder[2] in "\\/"
        unc = len(folder) > 2 and folder[0] in "\\/" and folder[1] in "\\/" and folder[2] not in "\\/"
        return drive_rooted or unc
    return folder.startswith("/")


def _names(name: str, windows: bool, pathext: str) -> list[str]:
    """The file names `name` runs as: on Windows, with each PATHEXT extension unless it has one."""
    if not windows:
        return [name]
    extensions = [ext for ext in pathext.split(";") if ext]
    if any(name.lower().endswith(ext.lower()) for ext in extensions):
        return [name]
    return [name + ext for ext in extensions]


def _runnable(candidate: str) -> bool:
    """Tell whether `candidate` is a file this process may run."""
    return os.path.isfile(candidate) and os.access(candidate, os.X_OK)
