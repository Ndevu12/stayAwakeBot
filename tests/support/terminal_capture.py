"""Runs a program with each of its standard streams on a terminal or a pipe, and reads what it
wrote to each."""
import os
import subprocess
import threading


def _endpoint(terminal: bool) -> tuple[int, int]:
    """Open a terminal, its output left as written, or a pipe. Returns the reading and writing ends."""
    if not terminal:
        return os.pipe()
    import pty
    import termios
    reading, writing = pty.openpty()
    settings = termios.tcgetattr(writing)
    settings[1] &= ~termios.OPOST
    termios.tcsetattr(writing, termios.TCSANOW, settings)
    return reading, writing


def _read_all(reading: int, into: list[bytes]) -> None:
    while True:
        try:
            piece = os.read(reading, 65536)
        except OSError:
            return
        if not piece:
            return
        into.append(piece)


def run_attached(argv: list[str], env: dict[str, str], *, stdout_terminal: bool, stderr_terminal: bool,
                 timeout: float = 60, cwd=None) -> tuple[bytes, bytes, int]:
    """Run a program with its output and error streams each on a terminal or a pipe. Takes the
    command line, its environment, which streams are terminals, and the folder it runs in. Returns
    what it wrote to each, and its exit status."""
    ends = [_endpoint(stdout_terminal), _endpoint(stderr_terminal)]
    written: list[list[bytes]] = [[], []]
    try:
        process = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=ends[0][1], stderr=ends[1][1],
                                   cwd=cwd)
    finally:
        for _reading, writing in ends:
            os.close(writing)
    readers = [threading.Thread(target=_read_all, args=(reading, into), daemon=True)
               for (reading, _writing), into in zip(ends, written)]
    for reader in readers:
        reader.start()
    try:
        status = process.wait(timeout=timeout)
    finally:
        for reader in readers:
            reader.join(timeout=timeout)
        for reading, _writing in ends:
            os.close(reading)
    return b"".join(written[0]), b"".join(written[1]), status
