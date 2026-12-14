"""saw-platform reads a variable that is not UTF-8 as main's `os.environ` holds it, byte for byte."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from tests.support.rust_probe import built_example

REPO_ROOT = Path(__file__).resolve().parents[1]
_VARIABLE = b"SAW_PROBE_VARIABLE"
_MAIN = """
import json, os, sys
from pathlib import Path
from stayawake.utils import env
points = lambda text: None if text is None else [ord(c) for c in str(text)]
name = sys.argv[1]
print(json.dumps({"text": points(os.environ.get(name)), "path": points(env.get(name)),
                  "untrimmed_path": points(os.environ.get(name) or None), "home": points(Path.home()),
                  "expanded_home": points(os.path.expanduser("~")),
                  "xdg_config_home": points(env.xdg_config_home()), "xdg_cache_home": points(env.xdg_cache_home()),
                  "xdg_state_home": points(env.xdg_state_home())}))
"""
_CASES = [
    {b"HOME": b"/home/b\xffd", b"XDG_CONFIG_HOME": b"/c/\xfe\xfdx", _VARIABLE: b"a\x80b"},
    {b"HOME": b"/home/b\xffd//", _VARIABLE: b"  /p/\xc3(\xa0  "},
    {b"HOME": b"/home/\xe2\x82", b"XDG_CONFIG_HOME": b"  /c/\xff  ", b"XDG_CACHE_HOME": b"/k\xff",
     b"XDG_STATE_HOME": b"\xf0\x9f\x98", _VARIABLE: b" "},
    {b"HOME": b"/home/plain", _VARIABLE: b"plain \xc3\xa9"},
    {b"HOME": b"", b"XDG_CONFIG_HOME": b"", _VARIABLE: b""},
    {b"XDG_CONFIG_HOME": b"/\xff"},
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class AVariableThatIsNotUtf8MatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "environment_text_probe")

    def answers(self, command: list, variables: dict[bytes, bytes]) -> dict:
        environment = {b"PYTHONPATH": os.pathsep.join([str(REPO_ROOT / "src"), str(REPO_ROOT)]).encode(), **variables}
        printed = subprocess.run(command + [_VARIABLE.decode()], env=environment, capture_output=True, check=True).stdout
        return json.loads(printed)

    def test_each_answer_keeps_the_bytes_main_keeps(self):
        for variables in _CASES:
            with self.subTest(variables=variables):
                main = self.answers([sys.executable, "-c", _MAIN], variables)
                rust = self.answers([str(self.tool)], variables)
                self.assertEqual(main.pop("expanded_home"), main["home"])
                self.assertEqual(rust, main)

    def test_the_home_keeps_bytes_that_are_not_utf8(self):
        rust = self.answers([str(self.tool)], _CASES[0])
        self.assertEqual(os.fsencode("".join(map(chr, rust["home"]))), b"/home/b\xffd")
        self.assertEqual(os.fsencode("".join(map(chr, rust["xdg_config_home"]))), b"/c/\xfe\xfdx")
