"""The operator's merge and rebase settings a replay carries into its holding copy, each a value
that names no program."""
from __future__ import annotations

import re
from typing import Callable

CARRIED = ("merge.ff", "merge.autoStash", "merge.conflictStyle", "merge.log", "merge.renames",
           "merge.directoryRenames", "merge.renormalize", "rebase.autoStash", "rebase.updateRefs",
           "rebase.rebaseMerges", "rebase.forkPoint", "rebase.backend")
LISTED = "^(" + "|".join(re.escape(key.lower()) for key in CARRIED) + ")$"


def settings_given(read: Callable[[str], "tuple[bool, str | None]"]) -> list[str]:
    """List the `-c` arguments that give git in a holding copy each carried setting a reader finds.
    Takes a reader that returns whether a key is set and its value, None for a key set with no
    value. Returns the arguments."""
    given: list[str] = []
    for key in CARRIED:
        found, value = read(key)
        if found:
            given += ["-c", key if value is None else f"{key}={value}"]
    return given
