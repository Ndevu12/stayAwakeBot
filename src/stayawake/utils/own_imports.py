#!/usr/bin/env python3
"""What this process's own Python still imports from after its search settings change."""
from __future__ import annotations

import os
import sys


def forget_folders(folders, *, keep: str | None = None, path: list[str] | None = None) -> list[str]:
    """Stop this process importing from each of `folders`: remove every import path entry that is
    one of them. Takes the absolute folders, the folder saw was imported from, which stays
    reachable, or None, and the import path, or None for this process's own. Returns the removed
    entries."""
    path = sys.path if path is None else path
    forgotten = {_place(folder) for folder in folders} - ({_place(keep)} if keep else set())
    removed = [entry for entry in path if entry and _place(entry) in forgotten]
    path[:] = [entry for entry in path if entry not in removed]
    return removed


def stop_reading_the_bytecode_cache_folder() -> None:
    """Make this process's own imports read and write bytecode beside the source again, and never in
    the folder PYTHONPYCACHEPREFIX named when it started."""
    sys.pycache_prefix = None


def _place(folder: str) -> str:
    """Name the place a folder is, the same way for every spelling of it. Takes the folder.
    Returns its normalised real path."""
    return os.path.normcase(os.path.realpath(folder))
