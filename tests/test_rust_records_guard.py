"""saw-git decides whether a place lies inside a git repository the same way main decides: the
same places lie inside one, and git is asked with the same arguments and environment, within a pass
and without one."""
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from stayawake.lib.git import allowlist, inside_a_repository
from stayawake.lib.git.run import real_git
from tests.support.records_sandbox import RecordsSandbox
from tests.support.registered_git_calls import hardened_in_the_rebuild, refused_in_the_rebuild
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")

PLACES = ["repo", "repo/a/b/not-made.json", "linked", "repo/.git/worktrees/linked", "bare.git", "repo/.git",
          "plain", "plain/not/yet/made.json", "outside", "outside/into", "outside/into/not-made.json",
          "empty/record.json", "dangling/record.json", "unfinished/record.json", "half/record.json", "lone",
          "shut/below/record.json"]
GITS = {"none": None, "other-failure": "echo 'fatal: something else' >&2; exit 1", "killed": "kill -9 $$",
        "not-a-repository": "echo 'fatal: not a git repository (or any of the parent directories): .git' >&2; exit 128"}
WITHIN_A_PASS = ["plain", "plain/not/yet/made.json", "outside", "lone", "repo", "waits", "waits/not/made.json"]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix" and real_git(), "needs cargo and git on Unix")
class TheRepositoryCheckMatchesMain(RecordsSandbox):

    def _main_inside(self, case: dict) -> list:
        place = Path(case["path"])
        with mock.patch.dict(os.environ, case["inherited"], clear=True), redirect_stderr(io.StringIO()):
            if not case.get("pass"):
                return [inside_a_repository.lies_inside_a_repository(place),
                        inside_a_repository.marks_a_repository(place), [{}, []]]
            with git_run.one_pass(), git_run.stalls_recorded() as stalled:
                inside = inside_a_repository.lies_inside_a_repository(place)
                answers = dict(git_run._UNANSWERED.get())
            return [inside, inside_a_repository.marks_a_repository(place), [answers, stalled]]

    def _compare_inside(self, case: dict) -> list:
        try:
            main, main_asked = self._main_inside(case), self._asked()
        except PermissionError:
            self.assertLess(sys.version_info, (3, 14), "main answers an entry it cannot look at from 3.14 on")
            self._asked()
            rust, rust_asked = self._probe({**case, "op": "inside"}), self._asked()
            self.assertEqual((rust[0], rust[1], rust_asked), (True, True, None))
            return [rust[0], False, rust[2]]
        rust, rust_asked = self._probe({**case, "op": "inside"}), self._asked()
        if main_asked is not None:
            main_asked = (hardened_in_the_rebuild("UNTRUSTED", main_asked[0]), main_asked[1])
        self.assertEqual(rust, main)
        self.assertEqual(rust_asked, main_asked)
        return [main[0], main_asked is not None, main[2]]

    def test_each_place_lies_inside_a_repository_as_main_finds_it(self):
        answers = {}
        for place in PLACES:
            with self.subTest(place=place):
                answers[place] = self._compare_inside({"path": str(self.root / place), "inherited": self.inherited})
        outside = {"plain", "plain/not/yet/made.json", "outside", "lone"}
        self.assertEqual({place for place, (inside, _, _) in answers.items() if not inside}, outside)
        self.assertEqual({place for place, (_, asked, _) in answers.items() if asked}, outside)

    def test_git_is_asked_alike_whatever_the_search_across_filesystems_inherited(self):
        for inherited in (None, "1", "true", "yes"):
            env = {**self.inherited, **({} if inherited is None else {"GIT_DISCOVERY_ACROSS_FILESYSTEM": inherited})}
            with self.subTest(inherited=inherited):
                self.assertEqual(self._compare_inside({"path": str(self.root / "plain"), "inherited": env})[:2],
                                 [False, True])

    def test_git_missing_or_failing_answers_inside_as_on_main(self):
        for name, script in GITS.items():
            env = {**self.inherited, "PATH": str(self._program(name, script))}
            for place in ("plain", "plain/not/yet/made.json"):
                with self.subTest(git=name, place=place):
                    answer = self._compare_inside({"path": str(self.root / place), "inherited": env})
                    self.assertEqual(answer[0], name != "not-a-repository")

    def test_git_is_asked_within_a_pass_as_main_asks_it(self):
        started, asked = time.monotonic(), {}
        for place in WITHIN_A_PASS:
            case = {"path": str(self.root / place), "inherited": self.inherited, "pass": True}
            with self.subTest(place=place):
                inside, git_ran, asked[place] = self._compare_inside(case)
                self.assertEqual([inside, git_ran], [place not in WITHIN_A_PASS[:4], place in WITHIN_A_PASS[:4]])
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(asked["plain"], [{str(self.root / "plain"): False}, []])
        self.assertEqual(asked["waits"], [{}, []])
        self.assertEqual(asked["waits/not/made.json"], [{}, []])

    def test_a_refused_question_says_why_in_mains_frame(self):
        err = io.StringIO()
        with mock.patch.object(allowlist, "RAISE_ON_REFUSAL", False), redirect_stderr(err):
            self.assertIsNone(git_run.run(self.root / "plain", ["checkout", "x"]))
        refusal_probe = built_example("saw-git", "git_refusal_probe")
        case = {"path": str(self.root / "plain"), "inherited": self.inherited, "hooks": str(self.hooks),
                "neutral": str(self.neutral)}
        rust = json.loads(subprocess.run([str(refusal_probe)], input=json.dumps(case), capture_output=True, text=True,
                                         check=True).stdout)
        said, defect = err.getvalue().strip(), " — this is a defect in saw; please report it"
        self.assertEqual(rust, f"saw: {refused_in_the_rebuild('UNTRUSTED', ['checkout', 'x'])}{defect}")
        self.assertTrue(said.startswith("saw: saw refused to run git checkout x as UNTRUSTED: ") and said.endswith(defect))


    def test_a_relative_place_lies_inside_while_the_current_folder_is_gone(self):
        self._asked()
        (self.root / "gone-rust").mkdir()
        rust = self._probe({"op": "inside", "path": "plain", "inherited": self.inherited,
                            "in_removed_folder": str(self.root / "gone-rust")})
        self.assertEqual((rust[0], self._asked()), (True, None))

        def main_answers() -> None:
            with mock.patch.dict(os.environ, self.inherited, clear=True), self.assertRaises(OSError):
                inside_a_repository.lies_inside_a_repository(Path("plain"))

        self._in_a_removed_folder("gone-main", main_answers)
        self.assertIsNone(self._asked())

if __name__ == "__main__":
    unittest.main()
