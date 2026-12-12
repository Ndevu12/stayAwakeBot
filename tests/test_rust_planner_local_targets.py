"""The engine's planner names the local targets main's target resolution names: the same repositories
under each path and glob, in the same order, the same named files, directories and links with the
same scope, the same folders left unread, and the same home folder for a run that names nothing."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import resolution
from stayawake.bots.security.targets import ScanOptions
from tests.support.gitrepo import GitSandbox
from tests.support.planner_trees import build_home, build_links, build_tree
from tests.support.rust_probe import built_example

LEFT_OUT = ["node_modules", "dist", ".git"]
MAIN_RAISES_ON_A_LINK_LOOP = sys.version_info < (3, 13)


def described(target) -> dict:
    """Describe one of main's targets in the probe's form. Takes the target. Returns the description."""
    return {"root": str(target.root), "include_only": None if target.include_only is None else list(target.include_only),
            "kind": target.kind, "within": target.within, "unread_destination": target.unread_destination,
            "rooted_at_a_repository": target.rooted_at_a_repository, "is_repo": target.is_repo,
            "names_one_file": target.names_one_file, "paths_are_project_relative": target.paths_are_project_relative,
            "scan_root": str(target.scan_root), "label": str(target.label), "skipped": list(target.skipped()),
            "where_paths_are_from": target.where_paths_are_from(), "unlooked_at": target.unlooked_at(),
            "destination_note": target.destination_note()}


def mains_answer(question: dict, exclude_dirs: list[str]):
    """Answer one planning question with main's own resolution. Takes the question and the folder
    names a walk leaves out. Returns the answer in the probe's form."""
    options = ScanOptions(exclude_dirs=set(exclude_dirs))
    patterns, ask = question.get("patterns", []), question["ask"]
    if ask == "discover":
        unreadable: list = []
        found = resolution.discover_local_repos(patterns, options, unreadable=unreadable)
        return {"repositories": [str(path) for path in found], "unreadable": [str(path) for path in unreadable]}
    if ask == "resolve":
        unsearched: list = []
        found = resolution.resolve_local_targets(patterns, options, unsearched=unsearched)
        return {"targets": [described(target) for target in found], "unsearched": [str(path) for path in unsearched]}
    if ask == "is_a_repository":
        return resolution.is_a_repository(Path(question["path"]))
    if ask == "enclosing_repo_root":
        return str(resolution.enclosing_repo_root(Path(question["path"]) if "path" in question else None))
    if ask == "bare_run_targets":
        return resolution.bare_run_targets(patterns)
    return resolution.no_repository_in(patterns, so_nothing_was=question["so_nothing_was"], name_one=question["name_one"])


def both(*patterns: str) -> list[dict]:
    """Ask for the repositories and the targets some patterns name. Takes the patterns. Returns the
    questions, one pair per pattern and one pair for all of them."""
    groups = [[pattern] for pattern in patterns] + ([list(patterns)] if len(patterns) > 1 else [])
    return [{"ask": ask, "patterns": group} for group in groups for ask in ("discover", "resolve")]


@contextlib.contextmanager
def working_in(folder: Path):
    """Run the body with the current folder set. Takes the folder."""
    before = os.getcwd()
    os.chdir(folder)
    try:
        yield
    finally:
        os.chdir(before)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class PlannerNamesWhatMainNames(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "planner_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()
        patched = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patched.start()
        self.addCleanup(patched.stop)
        self.tree = build_tree(self)

    maxDiff = None

    def ask(self, questions: list[dict], exclude_dirs=LEFT_OUT, cwd: Path | None = None) -> list:
        """Ask main and the probe the same questions and compare the answers. Takes the questions, the
        folder names left out and the current folder. Returns the probe's answers."""
        with working_in(cwd or self.root):
            main = [mains_answer(question, exclude_dirs) for question in questions]
        rust = self.rusts_answers(questions, exclude_dirs, cwd)
        for question, mains, engines in zip(questions, main, rust):
            self.assertEqual(mains, engines, question)
        return rust

    def rusts_answers(self, questions: list[dict], exclude_dirs=LEFT_OUT, cwd: Path | None = None) -> list:
        """Ask the probe some questions. Takes the questions, the folder names left out and the current
        folder. Returns its answers."""
        request = {"exclude_dirs": exclude_dirs, "questions": questions}
        return json.loads(subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True, text=True,
                                         check=True, cwd=cwd or self.root).stdout)

    def test_a_sweep_finds_the_repositories_main_finds(self):
        found = self.ask(both(str(self.tree)))
        repositories = found[0]["repositories"]
        self.assertIn(str(self.tree / "a"), repositories)
        self.assertIn(str(self.tree / "mirror.git"), repositories)
        self.assertNotIn(str(self.tree / "a" / "inner"), repositories)
        self.assertNotIn(str(self.tree / "node_modules" / "dep"), repositories)
        kinds = {target["root"]: target["kind"] for target in found[1]["targets"]}
        self.assertEqual("directory", kinds[str(self.tree / "vendored" / "pkg" / "sdk-core")])
        self.assertEqual("repository", kinds[str(self.tree / "linked")])

    def test_globs_match_what_main_matches(self):
        t = self.tree
        self.ask(both(f"{t}/*", f"{t}/a*", f"{t}/[ap]*", f"{t}/?", f"{t}/**", f"{t}/*/", f"{t}/pl*n",
                      f"{t}/.hid*", f"{t}/*/x/*", f"{t}/[!a]*"))

    def test_a_path_that_is_not_there_names_nothing(self):
        found = self.ask(both(str(self.tree / "nowhere"), str(self.tree / "a" / "nowhere"), f"{self.tree}/nowhere/*"))
        self.assertEqual([], found[1]["targets"])

    def test_a_named_file_is_rooted_where_its_folder_is_scanned_from(self):
        t = self.tree
        found = self.ask(both(f"{t}/a/src/deep/x.js", f"{t}/plain/notes.txt", f"{t}/plain/x/y/f.txt", f"{t}/star*name.js",
                              f"{t}/mirror.git/HEAD", f"{t}/vendored/pkg/sdk-core/a.js", f"{t}/partial/README.md"))
        self.assertEqual(["src/deep/x.js"], found[1]["targets"][0]["include_only"])

    def test_a_named_directory_is_read_from_its_repository(self):
        t = self.tree
        self.ask(both(f"{t}/a", f"{t}/a/src", f"{t}/a/src/deep", f"{t}/plain", f"{t}/plain/x", f"{t}/mirror.git",
                      f"{t}/mirror.git/refs", f"{t}/vendored/pkg/sdk-core", f"{t}/linked", f"{t}/emptygit", f"{t}/partial",
                      f"{t}/a/src/", f"{t}/a/./src", f"{t}/link-to-a"))

    def test_a_named_link_is_planned_by_itself_first(self):
        links = build_links(self.tree, self.home)
        names = ("to-file.js", "to-repo", "dangling", "keys", "rc") + (() if MAIN_RAISES_ON_A_LINK_LOOP else ("loop",))
        found = self.ask(both(*(str(links / name) for name in names), str(self.tree / "a" / "link-in-repo.js")))
        sensitive = [target["unread_destination"] for target in found[7]["targets"]]
        self.assertEqual(["SSH keys/config (~/.ssh)"], sensitive)
        self.ask(both(str(links)))

    @unittest.skipUnless(MAIN_RAISES_ON_A_LINK_LOOP, "main plans a link that loops on this Python")
    def test_a_link_that_loops_is_planned_where_main_raises(self):
        loop = build_links(self.tree, self.home) / "loop"
        question = {"ask": "resolve", "patterns": [str(loop)]}
        with working_in(self.root), self.assertRaises(RuntimeError):
            mains_answer(question, LEFT_OUT)
        [planned] = self.rusts_answers([question])
        self.assertEqual([("file", str(loop.parent)), ("directory", str(loop))],
                         [(target["kind"], target["root"]) for target in planned["targets"]])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root lists any folder")
    def test_a_folder_the_walk_cannot_list_is_named_or_left_unsearched(self):
        locked = self.tree / "plain" / "locked"
        self.new_repo("tree/plain/locked/r")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        found = self.ask(both(str(self.tree), str(locked), f"{self.tree}/plain/lock*", f"/{locked}", f"/{self.tree}/plain/lock*"))
        self.assertEqual([str(locked)], found[1]["unsearched"])
        self.assertEqual([f"/{locked}"], found[7]["unsearched"] + [target["root"] for target in found[7]["targets"]])

    def test_left_out_folders_are_left_out(self):
        self.ask(both(str(self.tree), f"{self.tree}/*"), exclude_dirs=["vendored", "plain", "a"])

    def test_relative_paths_are_read_from_the_current_folder(self):
        self.ask(both(".", "a", "a/src/deep/x.js", "pl*", "./a", "nowhere*", "a/../plain"), cwd=self.tree)
        self.ask(both(".", "deep/x.js", "../.."), cwd=self.tree / "a" / "src")

    def test_the_repository_a_folder_lies_in(self):
        t = self.tree
        folders = [t / "a" / "src" / "deep", t / "plain" / "x", t / "mirror.git" / "refs", t, t / "partial",
                   t / "vendored" / "pkg" / "sdk-core", t / "linked", t / "emptygit", t / "link-to-a" / "src"]
        self.ask([{"ask": "enclosing_repo_root", "path": str(folder)} for folder in folders]
                 + [{"ask": "is_a_repository", "path": str(folder)} for folder in folders]
                 + [{"ask": "is_a_repository", "path": str(t / name)} for name in ("a", "mirror.git", ".hidden/r")])
        self.ask([{"ask": "enclosing_repo_root"}], cwd=t / "a" / "src")

    def test_a_bare_run_looks_under_the_home_folder(self):
        build_home(self, self.home)
        found = self.ask([{"ask": "bare_run_targets", "patterns": []}, {"ask": "bare_run_targets", "patterns": ["~/code/*"]}]
                         + both(str(self.home), "~", "~/code/*", "~/code", "~/notes", "~nobody-here/x"))
        self.assertEqual([str(self.home)], found[0])
        with mock.patch.dict(os.environ, {"HOME": f"{self.home}/"}):
            self.ask([{"ask": "bare_run_targets", "patterns": []}] + both("~"))

    def test_the_line_for_no_repository_names_each_place(self):
        places = [str(self.home / "code"), "/elsewhere", f"{self.home}x/y", "relative/place"]
        self.ask([{"ask": "no_repository_in", "patterns": group, "so_nothing_was": "scanned", "name_one": "saw scan"}
                  for group in (places, [], [str(self.home)])])

    def test_a_target_named_twice_is_planned_once(self):
        t = self.tree
        found = self.ask(both(f"{t}/a", f"{t}/a/", f"{t}/./a", f"/{t}/a", f"{t}/a/src/deep/x.js", f"{t}/a/src/deep/x.js", str(t)))
        planned = [(target["root"], target["include_only"]) for target in found[-1]["targets"]]
        self.assertEqual(1, planned.count((str(t / "a"), None)))
        self.assertEqual(1, planned.count((str(t / "a"), ["src/deep/x.js"])))


if __name__ == "__main__":
    unittest.main()
