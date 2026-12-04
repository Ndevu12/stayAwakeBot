"""Find the program an editor keeps open."""
from __future__ import annotations

import os
import sys

from stayawake.utils import onpath


def _names() -> tuple[str, ...]:
    """Name the program on this system. Returns the names, the platform one first."""
    if sys.platform == "win32":
        return ("saw-mcp.exe", "saw-mcp")
    return ("saw-mcp",)


def _packaged(names: tuple[str, ...]) -> str | None:
    """Find a bundled binary beside this package. Returns its path, or None."""
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")
    for name in names:
        candidate = os.path.join(here, name)
        if os.path.isfile(candidate):
            return candidate
    return None

def _beside_saw(names: tuple[str, ...]) -> str | None:
    """Find a program in the folder the running saw was started from. Returns its path, or None.
    Only an absolute start path names that folder: a relative one, or `-c`, would name the folder
    saw runs in."""
    started_as = sys.argv[0] if sys.argv else ""
    if not os.path.isabs(started_as):
        return None
    folder = os.path.dirname(started_as)
    for name in names:
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def session_binary() -> str | None:
    """Find the program an editor keeps open. Returns its path, or None when it is not installed."""
    named = os.environ.get("SAW_MCP_BIN", "").strip()
    if named:
        return named if os.path.isfile(named) else None
    packaged = _packaged(_names())
    if packaged:
        return packaged
    beside = _beside_saw(_names())
    if beside:
        return beside
    for name in _names():
        found = onpath.program_on_path(name)
        if found:
            return found
    return None


def _standin_names() -> tuple[str, ...]:
    """Name the stand-in on this system. Returns the names, the platform one first."""
    if sys.platform == "win32":
        return ("saw-git-standin.exe", "saw-git-standin")
    return ("saw-git-standin",)


def standin_binary() -> str | None:
    """Find saw's git/gh stand-in. Returns its path, or None when it is not installed."""
    named = os.environ.get("SAW_STANDIN_BIN", "").strip()
    if named:
        return named if os.path.isfile(named) else None
    packaged = _packaged(_standin_names())
    if packaged:
        return packaged
    beside = _beside_saw(_standin_names())
    if beside:
        return beside
    for name in _standin_names():
        found = onpath.program_on_path(name)
        if found:
            return found
    return None
