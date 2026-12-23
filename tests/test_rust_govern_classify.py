"""The Rust `saw govern classify` answers every command line exactly as main's does: the same document,
written the same way, and the same exit, for each line of saw's shared table of command lines and for
each folder of saw's shared folder guard cases, one command at a time and through `--serve`."""
import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import govern as core
from stayawake.cli.commands import govern as govern_command, govern_classify_serve
from tests.lib.test_the_stand_in_guards_a_folder_exactly_as_saw_does import CASES_FILE, build_folder, environment
from tests.lib.test_classify_answers_as_the_stand_in_decides import COMMAND_LINES
from tests.support.classified_as_mains_standin_decides import classified, words_that_bring_nothing
from stayawake.lib.git import subcommand_options
from tests.support.rust_probe import built_program
from stayawake.lib.git.run import real_git

_LEFT_OUT = ("GIT_", "SAW_", "XDG_")


def _base() -> dict:
    """This process's environment without git's, saw's and the state folder's own variables."""
    return {name: value for name, value in os.environ.items() if not name.startswith(_LEFT_OUT)}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GovernClassifyAnswersAsMainDoes(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.saw = built_program("saw-cli", "saw")

    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.home = Path(os.path.realpath(made.name))
        (self.home / "sub").mkdir()
        (self.home / ".gitconfig").write_text("", encoding="utf-8")

    def variables(self, extra: dict | None = None) -> dict:
        return {**_base(), "HOME": str(self.home), "XDG_STATE_HOME": str(self.home / "state"), **(extra or {})}

    def mains(self, variables: dict, repo: str | None, tool: str | None, args: list[str], serve: bool = False,
              stdin: bytes = b"") -> tuple[str, int]:
        """Run main's classify in this process, answering as main's stand-in decides. Returns what it
        printed and its exit."""
        out = io.StringIO()
        with mock.patch.dict(os.environ, variables, clear=True), contextlib.chdir(self.home), \
                contextlib.redirect_stdout(out), mock.patch.object(core, "classify", classified):
            namespace = argparse.Namespace(serve=serve, repo=repo, tool=tool, args=args, json=True)
            if serve and repo is None and not args:
                answers = io.BytesIO()
                govern_classify_serve.serve(lambda r, t, a: govern_command._classified(r, t, a)[0], core.TOOLS,
                                            io.BytesIO(stdin), answers)
                return answers.getvalue().decode("ascii"), 0
            code = govern_command.run_classify(namespace)
        return out.getvalue(), code

    def rusts(self, variables: dict, repo: str | None, tool: str | None, args: list[str], serve: bool = False,
              stdin: bytes = b"") -> tuple[str, int]:
        """Run the Rust classify. Returns what it printed and its exit."""
        line = [str(self.saw), "govern", "classify", "--json", *(["--serve"] if serve else ["--tool", tool]),
                *(["--repo", repo] if repo is not None else []), *args]
        done = subprocess.run(line, cwd=self.home, env={**os.environ, **variables}, input=stdin, capture_output=True)
        return done.stdout.decode("ascii"), done.returncode

    def same(self, variables: dict, repo: str | None, tool: str | None, args: list[str], **given) -> str:
        """Ask both, with exactly the same environment. Returns main's text."""
        full = {**os.environ, **variables}
        for name in [name for name in full if name.startswith(_LEFT_OUT) and name not in variables]:
            del full[name]
        mains = self.mains(full, repo, tool, args, **given)
        self.assertEqual(self.rusts(full, repo, tool, args, **given), mains)
        return mains[0]

    def test_the_words_that_bring_nothing_are_mains_and_the_bundle_reads(self):
        read = {sub: frozenset(words) for sub, words in words_that_bring_nothing().items()}
        self.assertEqual(read, {"worktree": subcommand_options.WORKTREE_WORDS_THAT_BRING_NOTHING,
                                "submodule": subcommand_options.SUBMODULE_WORDS_THAT_BRING_NOTHING,
                                "bundle": frozenset({"verify", "list-heads"})})

    def test_every_shared_command_line_is_answered_alike(self):
        lines = json.loads(COMMAND_LINES.read_text(encoding="utf-8"))
        self.assertGreater(len(lines), 100)
        for line in lines:
            with self.subTest(line=line):
                printed = json.loads(self.same(self.variables(), str(self.home), line["tool"], ["--", *line["args"]]))
                if not line["checked"]:
                    self.assertTrue(not printed["checked"] or printed.get("reason") is not None, printed)

    def test_every_folder_guard_case_is_answered_alike(self):
        cases = json.loads(CASES_FILE.read_text(encoding="utf-8"))
        (self.home / ".gitconfig").write_text(cases["operator_settings"], encoding="utf-8")
        git = real_git()
        for case in cases["cases"]:
            with self.subTest(case["name"]):
                folder = build_folder(self.home / "cases" / case["name"], case, git)
                variables = {**_base(), **environment(self.home, case)}
                printed = json.loads(self.same(variables, str(folder), "git", ["--", *case["args"]]))
                if case["expected"].get("refused"):
                    self.assertTrue(printed["checked"], printed)
                self.assertEqual("run_with" in printed, not printed["checked"], printed)

    def test_a_repo_relative_to_here_and_an_unreadable_line_are_answered_alike(self):
        self.same(self.variables(), None, "git", ["--", "-C", "./sub/", "status"])
        self.same(self.variables(), "sub", "git", ["--", "--bogus", "status"])
        self.same(self.variables(), None, "gh", ["--", "-R", "o/r", "pr", "checkout", "1"])

    def test_serve_answers_each_line_alike(self):
        state = {"HOME": str(self.home), "XDG_STATE_HOME": str(self.home / "state"), "PATH": os.environ["PATH"],
                 "GIT_CONFIG_NOSYSTEM": "1"}
        requests = [
            {"tool": "git", "repo": str(self.home), "argv": ["status"], "environment": state},
            {"id": 7, "tool": "git", "repo": str(self.home), "argv": ["pull"], "environment": state},
            {"id": {"a": [1, "é"]}, "tool": "gh", "repo": str(self.home), "argv": ["pr", "view"], "environment": state},
            {"id": "x", "tool": "svn", "repo": str(self.home), "argv": [], "environment": state},
            {"tool": "git", "repo": "sub", "argv": [], "environment": state},
            {"tool": "git", "repo": str(self.home), "argv": [1], "environment": state},
            {"tool": "git", "repo": str(self.home), "argv": [], "environment": {"A": 1}},
            {"tool": "git", "repo": str(self.home), "argv": [], "environment": {"A=B": "1"}},
            {"tool": "git", "repo": str(self.home), "argv": ["a\u0000b"], "environment": state},
            {"tool": "git", "repo": str(self.home), "argv": ["status"], "environment": {**state, "GIT_DIR": "nowhere"}},
            ["not", "an", "object"],
        ]
        not_utf8 = b'{"tool": "git", "repo": "' + str(self.home).encode("ascii") + b'/caf\xe9", "argv": [], "environment": {}}\n'
        stdin = b"".join(json.dumps(request).encode("ascii") + b"\n" for request in requests) + not_utf8 + b"{not json\n\n"
        printed = self.same(self.variables(), None, None, [], serve=True, stdin=stdin)
        self.assertEqual(len(printed.splitlines()), len(requests) + 3)

    def test_serve_refuses_a_command_of_its_own_alike(self):
        self.same(self.variables(), str(self.home), None, ["--", "status"], serve=True)


if __name__ == "__main__":
    unittest.main()
