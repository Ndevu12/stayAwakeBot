"""Starts a program with an environment block written entry by entry."""
import ctypes
import os


def run_with_entries(argv, entries, given=b""):
    """Start a program with an environment block written entry by entry, a name given twice kept
    twice and each value byte for byte. Takes the program and its arguments, the entries and what to
    write to its input. Returns what it printed."""
    libc = ctypes.CDLL(None, use_errno=True)
    to_child, child_input = os.pipe()
    child_output, from_child = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(to_child, 0)
            os.dup2(from_child, 1)
            program = [os.fsencode(arg) for arg in argv]
            arguments = (ctypes.c_char_p * (len(program) + 1))(*program, None)
            environment = (ctypes.c_char_p * (len(entries) + 1))(*entries, None)
            libc.execve(program[0], arguments, environment)
        finally:
            os._exit(127)
    os.close(to_child)
    os.close(from_child)
    os.write(child_input, given)
    os.close(child_input)
    with os.fdopen(child_output, "rb") as printed:
        output = printed.read()
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        raise AssertionError(f"{argv[0]} ended with {status}: {output!r}")
    return output
