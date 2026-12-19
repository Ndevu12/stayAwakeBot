"""Runs one row step on one side: main as `python -m stayawake` from this checkout's source, or the
Rust build's `saw`, in the side's sandbox with the row's input and environment."""
import errno
import functools
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from tests.support.rust_probe import REPO_ROOT, built_program

SIDES = ("main", "rust")
SOURCE = REPO_ROOT / "src"
RUN_TIMEOUT = 300
MID_WRITE_ERRORS = frozenset({errno.ENOEXEC, errno.ETXTBSY, errno.EACCES, errno.ENOENT})
MID_WRITE_WAIT = 3


@functools.cache
def rust_saw() -> Path:
    """Build the Rust `saw` once per test run. Returns its path."""
    return built_program("saw-cli", "saw")


def program_for(side: str) -> list:
    """Name the program that runs `saw` on a side. Takes main or rust."""
    return [sys.executable, "-m", "stayawake"] if side == "main" else [str(rust_saw())]


def environment_for_side(sandbox, side: str, extra: dict) -> dict:
    """Build a side's environment: the sandbox's, main's source for main, then the row's entries, a
    null entry leaving its variable out."""
    environment = dict(sandbox.environment)
    if side == "main":
        environment["PYTHONPATH"] = str(SOURCE)
        if "PYTHONPYCACHEPREFIX" not in os.environ:
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
    for name, value in extra.items():
        if value is None:
            environment.pop(name, None)
        else:
            environment[name] = sandbox.filled(str(value))
    return environment


def run_side(sandbox, side: str, run) -> subprocess.CompletedProcess:
    """Run one step's command on a side. Returns the finished process, its streams as bytes."""
    argv = [*program_for(side), *[sandbox.filled(arg) if isinstance(arg, (str, bytes)) else str(arg)
                                  for arg in run.argv]]
    stdin = run.stdin.encode() if isinstance(run.stdin, str) else run.stdin
    options = dict(cwd=sandbox.filled(run.cwd), env=environment_for_side(sandbox, side, run.env),
                   capture_output=True, timeout=RUN_TIMEOUT)
    if stdin is None:
        options["stdin"] = subprocess.DEVNULL
    else:
        options["input"] = stdin
    if side == "rust":
        try:
            done = subprocess.run(argv, **options)
            if done.returncode != -signal.SIGKILL:
                return done
        except OSError as error:
            if error.errno not in MID_WRITE_ERRORS:
                raise
        time.sleep(MID_WRITE_WAIT)
    return subprocess.run(argv, **options)
