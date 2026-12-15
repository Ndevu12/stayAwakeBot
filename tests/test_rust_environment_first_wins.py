"""saw reads an environment that names a variable twice as main's `os.environ` reads it: the first
entry wins, for a variable a host check reads and for the proxy a download goes through."""
import ctypes
import json
import os
import sys
import unittest

from tests.support.rust_probe import built_example

HOST = "osv-vulnerabilities.storage.googleapis.com"
#: Variables of the suite's own environment that change an answer here, left out of every case.
ANSWER_VARIABLES = {b"HOME", b"GIT_DIR", b"REQUEST_METHOD"}

_MAIN_VARIABLE = """
import json, os, sys
from pathlib import Path
points = lambda text: None if text is None else [ord(c) for c in str(text)]
print(json.dumps({"text": points(os.environ.get(sys.argv[1])), "home": points(Path.home())}))
"""

_MAIN_PROXY = """
import json, sys, urllib.request
host = sys.argv[1]
proxies = urllib.request.getproxies_environment()
if "https" not in proxies or urllib.request.proxy_bypass_environment(host, proxies):
    print(json.dumps(None))
else:
    print(json.dumps(urllib.request._parse_proxy(proxies["https"])[3]))
"""


def suite_environment():
    """List the suite's own environment without the variables that change an answer here. Returns
    each entry as `name=value` bytes."""
    return [name + b"=" + value for name, value in os.environb.items()
            if name not in ANSWER_VARIABLES and not name.lower().endswith(b"_proxy")]


def run_with_entries(argv, entries, given=b""):
    """Start a program with an environment block written entry by entry, a name given twice kept
    twice. Takes the program and its arguments, the entries and what to write to its input. Returns
    what it printed."""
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


@unittest.skipIf(sys.platform == "win32", "an environment block with a name given twice is written with execve")
class FirstEntryWinsAsInMain(unittest.TestCase):

    def test_a_variable_a_host_check_reads_takes_its_first_entry(self):
        tool = built_example("saw-platform", "environment_text_probe")
        entries = suite_environment() + [b"HOME=/h/first", b"GIT_DIR=/g/first", b"HOME=/h/second", b"GIT_DIR=/g/second"]
        main = json.loads(run_with_entries([sys.executable, "-I", "-c", _MAIN_VARIABLE, "GIT_DIR"], entries))
        rebuild = json.loads(run_with_entries([tool, "GIT_DIR"], entries))
        self.assertEqual(main["text"], [ord(c) for c in "/g/first"])
        self.assertEqual((rebuild["text"], rebuild["home"]), (main["text"], main["home"]))

    def test_a_download_goes_through_the_proxy_main_goes_through(self):
        tool = built_example("saw-platform", "network_probe")
        entries = suite_environment() + [b"https_proxy=http://127.0.0.1:9", b"no_proxy=x", b"no_proxy=googleapis.com"]
        main = json.loads(run_with_entries([sys.executable, "-I", "-c", _MAIN_PROXY, HOST], entries))
        asked = json.dumps({"ask_about": "process_proxy", "host": HOST}).encode() + b"\n"
        rebuild = json.loads(run_with_entries([tool], entries, asked))
        self.assertEqual(main, "127.0.0.1:9")
        self.assertEqual(rebuild, [main, None])


if __name__ == "__main__":
    unittest.main()
