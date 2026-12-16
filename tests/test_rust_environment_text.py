"""saw reads a variable that is not UTF-8 as main's `os.environ` holds it, byte for byte, and hands
it on to the programs it starts, git included, as main does."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git import allowlist, contexts
import importlib
from tests.support.operator_config_reads import refused_outside_a_repository
from tests.support.registered_git_calls import hardened_in_the_rebuild, refused_in_the_rebuild
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")

REPO_ROOT = Path(__file__).resolve().parents[1]
_VARIABLE = b"SAW_PROBE_VARIABLE"
#: Variables of the suite's own environment that change an answer here. A case sets the ones it
#: needs, and main and the rebuild both run without the rest.
ANSWER_PREFIXES = (b"XDG_", b"SAW_", b"GIT_", b"LC_", b"PYTHON")
ANSWER_VARIABLES = {b"HOME", b"PATH", b"LANG", b"LANGUAGE"}


def without_answer_variables(environment):
    """Leave out of an environment the variables that change an answer here. Takes the environment.
    Returns the rest."""
    return {name: value for name, value in environment.items()
            if not name.startswith(ANSWER_PREFIXES) and name not in ANSWER_VARIABLES}

_MAIN = """
import json, os, sys
from pathlib import Path
from stayawake.utils import env
points = lambda text: None if text is None else [ord(c) for c in str(text)]
name = sys.argv[1]
expanded = os.environ.get("SAW_PROBE_PATH")
print(json.dumps({"text": points(os.environ.get(name)), "path": points(env.get(name)),
                  "expanded": None if expanded is None else points(os.path.expanduser(expanded)),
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
    {b"HOME": b"/home/b\xffd/", b"SAW_PROBE_PATH": b"~/\xff/x"},
    {b"HOME": b"/h", b"SAW_PROBE_PATH": b"~root/\xfe"},
    {b"HOME": b"/h", b"SAW_PROBE_PATH": b"~no-such-user\xff/x"},
    {b"HOME": b"/h", b"SAW_PROBE_PATH": b"~\xff"},
    {b"HOME": b"/h", b"SAW_PROBE_PATH": b"/a/\xff"},
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class AVariableThatIsNotUtf8MatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "environment_text_probe")

    def answers(self, command: list, variables: dict[bytes, bytes]) -> dict:
        search_path = os.pathsep.join([str(REPO_ROOT / "src"), str(REPO_ROOT)]).encode()
        case = {**without_answer_variables(os.environb), b"PYTHONPATH": search_path, **variables}
        printed = subprocess.run(command + [_VARIABLE.decode()], env=case, capture_output=True, check=True).stdout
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


def _written(text: str):
    """Write text in the git probe's form: UTF-8 text unchanged, other text in its code points."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return [ord(c) for c in text]


def _written_name(name: str) -> str:
    written = _written(name)
    return written if isinstance(written, str) else f"points:[{', '.join(map(str, written))}]"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class AProgramReceivesAVariableThatIsNotUtf8AsMainPassesIt(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "environment_text_probe")
        cls.git_tool = built_example("saw-git", "git_prepared")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="environment-text-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def test_a_program_saw_starts_receives_the_bytes(self):
        value = b"a\xff\x80b \xc3("
        started_with = {**without_answer_variables(os.environb), _VARIABLE: value}
        subprocess.run([str(self.tool), "child", str(self.work / "rust")], env=started_with, check=True)
        subprocess.run(["/bin/sh", "-c", 'printf %s "$SAW_PROBE_VARIABLE" > "$1"', "sh", str(self.work / "main")],
                       env=started_with, check=True)
        self.assertEqual((self.work / "rust").read_bytes(), value)
        self.assertEqual((self.work / "rust").read_bytes(), (self.work / "main").read_bytes())
        self.assertEqual((self.work / "rust.asked").read_bytes(), (self.work / "main").read_bytes())

    def test_git_receives_the_environment_main_gives_it(self):
        hooks, neutral = self.work / "hooks", self.work / "neutral" / "dir"
        hooks.mkdir()
        neutral.mkdir(parents=True)
        inherited = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.fsdecode(b"/home/b\xffd"),
                     "SAW_PROBE_VARIABLE": os.fsdecode(b"a\xff"), os.fsdecode(b"SAW_\xfe"): "x",
                     "GIT_AUTHOR_NAME": os.fsdecode(b"n\xff"), "GIT_DIR": os.fsdecode(b"/r\xff/.git"),
                     "SAW_GOVERN_SYSTEM": "1"}
        callers = [None, {**inherited, "GIT_INDEX_FILE": os.fsdecode(b"/i\xff"), "LANG": os.fsdecode(b"\xff")}]
        cases = [{"context": context, "repo": None, "owned": False, "args": args, "env": env, "named": None,
                  "inherited": inherited, "hooks": str(hooks), "neutral": str(neutral)}
                 for context in ("UNTRUSTED", "SAW_OWNED", "OPERATOR_PUSH", "OPERATOR_CONFIG")
                 for args in (["config", "--global", "--list", "-z"], ["config", "--get-regexp", "--", "^credential"],
                              ["init", "--bare", "--quiet", "--object-format=sha1", "--template=", "--", "/saw/repo.git"], ["ls-remote", "u"])
                 for env in callers]
        sent = [{**case, "inherited": {_written_name(k): _written(v) for k, v in case["inherited"].items()},
                 "env": None if case["env"] is None else {_written_name(k): _written(v) for k, v in case["env"].items()}}
                for case in cases]
        printed = subprocess.run([str(self.git_tool)], input="\n".join(json.dumps(c) for c in sent), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(cases))
        allowed = []
        for case, line in zip(cases, printed):
            with self.subTest(context=case["context"], args=case["args"], callers=case["env"] is not None):
                rust = json.loads(line)
                inherited, env = case["inherited"], case["env"]
                rebuilt = refused_in_the_rebuild(case["context"], case["args"]) or refused_outside_a_repository(case, inherited)
                if rebuilt:
                    self.assertEqual(rust, {"refused": rebuilt})
                    continue
                with mock.patch.object(contexts, "_hooks_dir", hooks), mock.patch.object(contexts, "_neutral_dir", neutral), \
                        mock.patch.object(allowlist, "RAISE_ON_REFUSAL", True), mock.patch.dict(os.environ, inherited, clear=True):
                    try:
                        argv, main_env, cwd = git_run._prepare(None, list(case["args"]), env, getattr(contexts, case["context"]),
                                                               None)
                    except allowlist.GitRefused as refused:
                        self.assertEqual(rust, {"refused": str(refused)})
                        continue
                self.assertEqual(rust, {"argv": hardened_in_the_rebuild(case["context"], argv), "env": {_written_name(k): _written(v) for k, v in main_env.items()},
                                        "cwd": cwd})
                self.assertEqual(rust["env"]["SAW_PROBE_VARIABLE"], [ord(c) for c in os.fsdecode(b"a\xff")])
                self.assertEqual(rust["env"][_written_name(os.fsdecode(b"SAW_\xfe"))], "x")
                allowed.append(case["context"])
        self.assertEqual(set(allowed), {"UNTRUSTED", "SAW_OWNED", "OPERATOR_CONFIG"})
