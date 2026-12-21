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
ASKED_ID = b"{question_id}"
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
    elif ASKED_ID not in stdin:
        options["input"] = stdin
    started = functools.partial(run_answering, stdin) if stdin and ASKED_ID in stdin else subprocess.run
    if side == "rust":
        try:
            done = started(argv, **options)
            if done.returncode != -signal.SIGKILL:
                return done
        except OSError as error:
            if error.errno not in MID_WRITE_ERRORS:
                raise
        time.sleep(MID_WRITE_WAIT)
    return started(argv, **options)


def run_answering(answers: bytes, argv: list, *, timeout: int, capture_output: bool, **options) -> subprocess.CompletedProcess:
    """Run a command that writes JSON questions on its error stream, answering each with the next line of `answers`
    with the question's id at `{question_id}`, and ending the input after the last line."""
    import json
    import threading
    lines = answers.splitlines(keepends=True)
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
    timer = threading.Timer(timeout, process.kill)
    timer.start()
    output: list = []
    reader = threading.Thread(target=lambda: output.append(process.stdout.read()))
    reader.start()
    written = bytearray()
    try:
        if not lines:
            process.stdin.close()
        for line in iter(process.stderr.readline, b""):
            written += line
            try:
                asked = json.loads(line)
            except ValueError:
                continue
            if not (isinstance(asked, dict) and asked.get("event") == "ask") or process.stdin.closed:
                continue
            try:
                process.stdin.write(lines.pop(0).replace(ASKED_ID, str(asked.get("id")).encode()))
                process.stdin.flush()
                if not lines:
                    process.stdin.close()
            except BrokenPipeError:
                pass
    finally:
        reader.join()
        process.wait()
        timer.cancel()
        if not process.stdin.closed:
            process.stdin.close()
    return subprocess.CompletedProcess(argv, process.returncode, output[0] if output else b"", bytes(written))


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
