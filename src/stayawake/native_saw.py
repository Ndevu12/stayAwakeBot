"""Run the `saw` program installed beside the running command, for the `stayawake` alias."""
from __future__ import annotations

import os
import subprocess
import sys

MISSING = "stayawake: the saw program is not installed beside this command. Reinstall stayawakebot."


def saw_beside(command: str, platform: str = sys.platform) -> str | None:
    """Find `saw` in the folder the command's real file is in. Returns its path, or None."""
    folder = os.path.dirname(os.path.realpath(command))
    saw = os.path.join(folder, "saw.exe" if platform == "win32" else "saw")
    return saw if os.path.isfile(saw) else None


def main() -> None:
    """Replace this process with the `saw` beside it, or on Windows run it and exit with its code."""
    saw = saw_beside(sys.argv[0])
    if saw is None:
        sys.exit(MISSING)
    try:
        if sys.platform == "win32":
            sys.exit(subprocess.run([saw, *sys.argv[1:]], check=False).returncode)
        os.execv(saw, [saw, *sys.argv[1:]])
    except OSError as error:
        sys.exit(f"stayawake: {saw} could not start ({error}).")
