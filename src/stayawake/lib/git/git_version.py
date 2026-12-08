#!/usr/bin/env python3
"""The version of the git saw runs."""
from __future__ import annotations

import functools

from stayawake.lib.git.run import OPERATOR_CONFIG, run


def read_version(said: str) -> "tuple[int, int, int] | None":
    """Read the version `git version` names. Takes what it printed, such as "git version 2.39.3
    (Apple Git-145)". Returns its major, minor and patch numbers, or None when it names none."""
    named = said.removeprefix("git version ").split()
    if not said.startswith("git version ") or not named:
        return None
    numbers: list[int] = []
    for part in named[0].split(".")[:3]:
        if not part.isdigit():
            break
        numbers.append(int(part))
    if len(numbers) < 2:
        return None
    return numbers[0], numbers[1], numbers[2] if len(numbers) > 2 else 0


@functools.lru_cache(maxsize=1)
def running() -> "tuple[int, int, int] | None":
    """Read the version of the git saw runs. Returns its major, minor and patch numbers, or None
    when git does not say."""
    done = run(None, ["version"], context=OPERATOR_CONFIG)
    return read_version(done.stdout) if done is not None and done.returncode == 0 else None
