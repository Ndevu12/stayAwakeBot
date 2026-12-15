"""saw-git hands git a repository and a hooks folder whose names are not UTF-8 as main does: the same
argument bytes, and the same answer from that repository."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git import contexts, owned
import importlib
from tests.support.registered_git_calls import hardened_in_the_rebuild
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")

CONTEXTS = {"UNTRUSTED": contexts.UNTRUSTED, "SAW_OWNED": contexts.SAW_OWNED}
NOT_UTF8_REPOSITORY = b"caf\xe9-\xff-repo"
NOT_UTF8_HOOKS = b"hooks-\xfe"
QUESTIONS = [
    ("UNTRUSTED", ["rev-parse", "--show-toplevel"]),
    ("UNTRUSTED", ["rev-parse", "--path-format=absolute", "--git-common-dir"]),
    ("UNTRUSTED", ["config", "--get-regexp", "--", "^saw\\.marker$"]),
    ("UNTRUSTED", ["log", "--merges", "--branches", "--tags", "--remotes", "--diff-merges=first-parent", "--name-only",
                   "--format=%x01%H"]),
    ("UNTRUSTED", ["rev-parse", "--verify", "HEAD"]),
    ("SAW_OWNED", ["init", "-q"]),
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix" and git_run.real_git(),
                     "needs cargo, git and a system that names files in bytes")
class ARepositoryNamedInBytesMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-git", "git_repo_bytes_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="git-repo-bytes-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.hooks = Path(os.fsdecode(os.fsencode(self.work / "hooks") + b"/" + NOT_UTF8_HOOKS))
        self.neutral = self.work / "neutral" / "dir"
        self.hooks.mkdir(parents=True)
        self.neutral.mkdir(parents=True)
        self.repo = Path(os.fsdecode(os.fsencode(self.work) + b"/" + NOT_UTF8_REPOSITORY))
        self.repo.mkdir()
        named = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                 "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        for args in (["init", "-q"], ["config", "saw.marker", "reached"], ["commit", "-q", "--allow-empty", "-m", "one"]):
            subprocess.run(["git", "-C", self.repo, *args], check=True, env={**os.environ, **named})
        for name, value in (("_hooks_dir", self.hooks), ("_neutral_dir", self.neutral)):
            patcher = mock.patch.object(contexts, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _main(self, context: str, args: list[str]) -> dict:
        owned.own(self.repo) if context == "SAW_OWNED" else None
        try:
            argv, _env, _cwd = git_run._prepare(self.repo, list(args), None, CONTEXTS[context])
            answer = git_run.stdout_bytes(self.repo, list(args), context=CONTEXTS[context])
        finally:
            owned.disown(self.repo)
        return {"argv": [os.fsencode(arg).hex() for arg in hardened_in_the_rebuild(context, argv)], "stdout": None if answer is None else answer.hex()}

    def test_each_question_reaches_the_repository_as_main_asks_it(self):
        cases = [{"repo": os.fsencode(self.repo).hex(), "hooks": os.fsencode(self.hooks).hex(),
                  "neutral": str(self.neutral), "context": context, "args": args} for context, args in QUESTIONS]
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(cases))
        for (context, args), line in zip(QUESTIONS, printed):
            with self.subTest(context=context, args=args):
                rust = json.loads(line)
                self.assertEqual(rust, self._main(context, args))
                self.assertIsNotNone(rust["stdout"])
        toplevel = json.loads(printed[0])["stdout"]
        self.assertEqual(bytes.fromhex(toplevel).rstrip(b"\n"), os.fsencode(self.repo))


if __name__ == "__main__":
    unittest.main()
