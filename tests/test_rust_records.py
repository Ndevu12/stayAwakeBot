"""saw-platform keeps saw's records only outside every git repository, deciding the same way main
decides: the same places lie inside a repository, git is asked with the same arguments and
environment, and each read and write of a record ends the same way on both."""
import importlib
import io
import json
import time
import os
import shutil
import sys
import stat
import subprocess
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from stayawake.bots.security import records
from stayawake.lib.git import allowlist, contexts, inside_a_repository
from stayawake.lib.git.run import real_git
from stayawake.utils import atomicwrite
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")

PLACES = ["repo", "repo/a/b/not-made.json", "linked", "repo/.git/worktrees/linked", "bare.git", "repo/.git",
          "plain", "plain/not/yet/made.json", "outside", "outside/into", "outside/into/not-made.json",
          "empty/record.json", "dangling/record.json", "unfinished/record.json", "half/record.json", "lone",
          "shut/below/record.json"]
GITS = {"none": None, "other-failure": "echo 'fatal: something else' >&2; exit 1", "killed": "kill -9 $$",
        "not-a-repository": "echo 'fatal: not a git repository (or any of the parent directories): .git' >&2; exit 128"}
CACHES = {"outside": ("cache", "push-record/a.json"), "inside": ("repo/cache", "push-record/a.json"),
          "not-made": ("not/made/cache", "a.json"), "linked-into": ("outside/into", "a.json"),
          "record-folder-linked": ("linked-cache", "push-record/a.json"),
          "record-linked": ("record-cache", "a.json"), "record-linked-outside": ("outside-record-cache", "a.json")}
WITHIN_A_PASS = ["plain", "plain/not/yet/made.json", "outside", "lone", "repo", "waits", "waits/not/made.json"]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix" and real_git(), "needs cargo and git on Unix")
class TheRecordGuardMatchesMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "records_probe")

    def setUp(self):
        super().setUp()
        self.hooks, self.neutral = self.root / "hooks", self.root / "neutral" / "dir"
        for name, folder in (("_hooks_dir", self.hooks), ("_neutral_dir", self.neutral)):
            folder.mkdir(parents=True)
            patcher = mock.patch.object(contexts, name, folder)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.recording = self._program("recording", f"printf '%s\\n' \"$@\" > {self.root}/asked-args\n"
                                                    f"env > {self.root}/asked-env\nexec {real_git()} \"$@\"")
        self.inherited = {**os.environ, "PATH": f"{self.recording}{os.pathsep}{os.environ['PATH']}",
                          "LANGUAGE": "fr:en", "LC_ALL": "fr_FR.UTF-8"}
        self.inherited.pop("GIT_DISCOVERY_ACROSS_FILESYSTEM", None)
        self._layout(self.root)

    def _program(self, name: str, script: "str | None") -> Path:
        folder = self.root / "bin" / name
        folder.mkdir(parents=True)
        if script is not None:
            (folder / "git").write_text(f"#!/bin/sh\n{script}\n")
            (folder / "git").chmod(0o755)
        return folder

    def _layout(self, root: Path) -> None:
        repo = self.new_repo(str(root.relative_to(self.root) / "repo"))
        self.git(repo, "commit", "-q", "--allow-empty", "-m", "one")
        self.git(repo, "worktree", "add", "-q", str(root / "linked"))
        self.git(root, "init", "-q", "--bare", str(root / "bare.git"))
        for folder in ("plain", "outside", "repo/sub", "repo/records", "empty/.git", "dangling", "unfinished/objects",
                       "unfinished/refs", "half", "lone", "shut", "cache", "linked-cache/saw", "record-cache/saw",
                       "outside-record-cache/saw"):
            (root / folder).mkdir(parents=True, exist_ok=True)
        (root / "outside" / "into").symlink_to(root / "repo" / "sub")
        (root / "dangling" / ".git").symlink_to(root / "nowhere")
        for name, text in (("unfinished/HEAD", "not a reference\n"), ("half/HEAD", ""), ("half/commondir", ""),
                           ("lone/HEAD", ""), ("repo/forged.json", "forged"), ("repo/records/a.json", "forged")):
            (root / name).write_text(text)
        (root / "linked-cache" / "saw" / "push-record").symlink_to(root / "repo" / "records")
        (root / "record-cache" / "saw" / "a.json").symlink_to(root / "repo" / "forged.json")
        (root / "plain" / "elsewhere.json").write_text("kept")
        (root / "outside-record-cache" / "saw" / "a.json").symlink_to(root / "plain" / "elsewhere.json")
        waits = self.new_repo(str(root.relative_to(self.root) / "waits"))
        (waits / ".git" / "config").unlink()
        os.mkfifo(waits / ".git" / "config")
        (root / "shut").chmod(0o600)
        self.addCleanup((root / "shut").chmod, 0o755)

    def _asked(self) -> "tuple | None":
        args, env = self.root / "asked-args", self.root / "asked-env"
        if not args.exists():
            return None
        asked = (args.read_text().splitlines(), sorted(env.read_text().splitlines()))
        args.unlink()
        env.unlink()
        return asked

    def _probe(self, case: dict) -> list:
        line = json.dumps({**case, "hooks": str(self.hooks), "neutral": str(self.neutral)})
        return json.loads(subprocess.run([str(self.tool)], input=line, capture_output=True, text=True,
                                         check=True).stdout)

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

    def test_a_refused_question_says_mains_sentence(self):
        err = io.StringIO()
        with mock.patch.object(allowlist, "RAISE_ON_REFUSAL", False), redirect_stderr(err):
            self.assertIsNone(git_run.run(self.root / "plain", ["checkout", "x"]))
        rust = self._probe({"op": "refused", "path": str(self.root / "plain"), "inherited": self.inherited})
        self.assertEqual(rust, err.getvalue().strip())
        self.assertTrue(rust.endswith("this is a defect in saw; please report it"))

    def _main_kept(self, cache: Path, record: Path, within: bool) -> list:
        with mock.patch.dict(os.environ, {**self.inherited, "XDG_CACHE_HOME": str(cache)}, clear=True):
            if not within:
                return [records.kept(), records.kept(record), [{}, []]]
            with git_run.one_pass(), git_run.stalls_recorded() as stalled:
                kept = [records.kept(), records.kept(record)]
                answers = dict(git_run._UNANSWERED.get())
            return [*kept, [answers, stalled]]

    def test_records_are_kept_where_main_keeps_them(self):
        kept = {}
        for name, (cache, record) in CACHES.items():
            cache = self.root / cache
            for within in (False, True):
                with self.subTest(cache=name, within_a_pass=within):
                    main = self._main_kept(cache, cache / "saw" / record, within)
                    self.assertEqual(self._probe({"op": "kept", "path": str(cache / "saw" / record), "pass": within,
                                                  "inherited": {**self.inherited, "XDG_CACHE_HOME": str(cache)}}), main)
                    kept[name] = main[:2]
                    self._asked()
        self.assertEqual(kept, {"outside": [True, True], "inside": [False, False], "not-made": [True, True],
                                "linked-into": [False, False], "record-folder-linked": [True, False],
                                "record-linked": [True, False], "record-linked-outside": [True, True]})

    def _main_operations(self, cache: Path, record: Path, inherited: dict) -> tuple:
        def read_text() -> list:
            try:
                return [records.read_text(record), None]
            except records.NotKept as refused:
                return ["failed", str(refused)]
            except (OSError, ValueError):
                return ["failed", None]

        def not_kept() -> "str | None":
            return None if records.kept(record) else records.NOT_KEPT

        out, err = [], io.StringIO()
        records._told.clear()
        with mock.patch.dict(os.environ, {**inherited, "XDG_CACHE_HOME": str(cache)}, clear=True), \
                mock.patch.object(git_run, "_told_no_git", False), redirect_stderr(err):
            out.append(read_text())
            for link in (atomicwrite.REFUSE_A_LINK, atomicwrite.FOLLOW_A_TRUSTED_LINK):
                for step in ("read_back", "replace", "read_back"):
                    if step == "replace":
                        written, refused = records.replace(record, b"written by saw", at_a_link=link), not_kept()
                        out.append([written if written or refused else "not written", refused])
                    else:
                        raw = records.read_back(record, 64, at_a_link=link)
                        out.append([None if raw is None else raw.decode("utf-8", "replace"), not_kept()])
            out.append(read_text())
            try:
                records.make_folder(record.parent / "more")
                out.append(["made", None])
            except records.NotKept as refused:
                out.append(["failed", str(refused)])
            except OSError:
                out.append(["failed", None])
        return out, " ".join(err.getvalue().split())

    def _tree(self, root: Path) -> list:
        entries = []
        for here, folders, files in os.walk(root):
            folders[:] = [f for f in folders if f not in (".git", "bare.git", "shut", "hooks", "neutral", "bin")
                          and not (Path(here) / f).is_symlink()]
            for name in sorted(folders + files):
                path = Path(here) / name
                found = os.lstat(path)
                kind = "link" if stat.S_ISLNK(found.st_mode) else "folder" if stat.S_ISDIR(found.st_mode) else "file"
                content = (path.read_text() if kind == "file" and name != ".git"
                           else os.readlink(path).replace(str(root), "<root>") if kind == "link" else "")
                entries.append((str(path.relative_to(root)), kind, content, stat.S_IMODE(found.st_mode)))
        return sorted(entries)

    def test_each_read_and_write_of_a_record_ends_as_it_does_on_main(self):
        main_root, rust_root = self.root / "main", self.root / "rust"
        for root in (main_root, rust_root):
            self._layout(root)
        no_git = {**self.inherited, "PATH": str(self._program("none", None))}
        cases = [(name, cache, record, self.inherited) for name, (cache, record) in CACHES.items()]
        for name, cache, record, inherited in [*cases, ("no-git", "cache-no-git", "a.json", no_git)]:
            with self.subTest(cache=name):
                main, said = self._main_operations(main_root / cache, main_root / cache / "saw" / record, inherited)
                rust = self._probe({"op": "operations", "path": str(rust_root / cache / "saw" / record),
                                    "inherited": {**inherited, "XDG_CACHE_HOME": str(rust_root / cache)}})
                self.assertEqual(rust["steps"], main)
                self.assertEqual(" ".join(" ".join(rust["said"]).split()), said)
                refused = any(not_kept for _, not_kept in main[1:])
                no_git_said = "saw: no git was found on PATH apart from a git stand-in, so saw ran no git command."
                self.assertEqual(said, " ".join(([no_git_said] if name == "no-git" else []) + [records.NOT_KEPT])
                                 if refused else "")
        self.assertEqual(self._tree(rust_root), self._tree(main_root))
        self.assertIn(("cache/saw/push-record/a.json", "file", "written by saw", 0o600), self._tree(main_root))
        self.assertEqual((main_root / "repo" / "forged.json").read_text(), "forged")


if __name__ == "__main__":
    unittest.main()
