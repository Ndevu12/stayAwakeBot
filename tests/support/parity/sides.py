"""Runs one row step on one side: main as `python -m stayawake` from this checkout's source, or the
Rust build's `saw`, in the side's sandbox with the row's input and environment."""
import errno
import functools
import os
import select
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
END_OF_INPUT = b"\x04"
READ_SIZE = 4096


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
    stdin = sandbox.filled(run.stdin)
    stdin = stdin.encode() if isinstance(stdin, str) else stdin
    if run.tty:
        return run_on_a_terminal(argv, sandbox.filled(run.cwd), environment_for_side(sandbox, side, run.env), stdin or b"")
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


def run_on_a_terminal(argv: list, cwd: str, environment: dict, typed: bytes) -> subprocess.CompletedProcess:
    """Run a command with a pseudo-terminal as its input, output and errors, the input typed there
    and then ended. Returns the finished process, all it wrote as its error stream."""
    import pty
    controller, terminal = pty.openpty()
    try:
        process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=terminal, stdout=terminal, stderr=terminal,
                                   start_new_session=True)
    finally:
        os.close(terminal)
    written = bytearray()
    try:
        os.write(controller, typed + END_OF_INPUT)
        deadline = time.monotonic() + RUN_TIMEOUT
        while select.select([controller], [], [], max(0.0, deadline - time.monotonic()))[0]:
            try:
                chunk = os.read(controller, READ_SIZE)
            except OSError:
                break
            if not chunk:
                break
            written += chunk
    finally:
        os.close(controller)
    try:
        code = process.wait(timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        process.kill()
        code = process.wait()
    return subprocess.CompletedProcess(argv, code, b"", bytes(written))
