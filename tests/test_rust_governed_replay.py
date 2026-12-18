"""saw-git's governed replay reads what main's does: the holding folder's refusals and clearing, the
location of a command's repository, the copy made of it, the uncommitted changes it carries, and what
a merge, a checkout, a rebase step, a fetch and a pull change there, and it refuses wherever main
refuses. A command run below the top copies the whole index, where main copies only its folder's."""
import contextlib
import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git import git_version, holding_directory, replay, typed_command
from stayawake.lib.git.write import working_tree
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

LOG_BYTES = 13 << 20
FAKE_SSH = '#!/bin/sh\nfor last; do :; done\nexec sh -c "git ${last#git-}"\n'
OBJECT_ID = re.compile(r"\b[0-9a-f]{40}\b")
CONVERTED = "one\n$Id$\ntwo\n"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheGovernedReplayReadsAsMainDoes(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-git", "governed_replay_probe")

    def setUp(self):
        super().setUp()
        plain_messages = mock.patch.dict(os.environ, {"LC_ALL": "C", "LANG": "C"})
        plain_messages.start()
        self.addCleanup(plain_messages.stop)
        self.folders = {"empty_hooks": str(self.root / "saw" / "hooks"), "neutral": str(self.root / "saw" / "neutral" / "dir")}

    def probe(self, request: dict) -> dict:
        line = subprocess.run([str(self.tool)], input=json.dumps({**self.folders, **request}), capture_output=True, text=True,
                              check=True).stdout
        return json.loads(line)

    def repository(self, name: str = "repo") -> Path:
        repo = self.new_repo(name)
        self.write(repo, "a.txt", "one\ntwo\n")
        self.commit(repo, "first")
        self.git(repo, "checkout", "-q", "-b", "topic")
        self.write(repo, "a.txt", "one\nTWO\n")
        self.write(repo, "lib/b.txt", "new\n")
        self.commit(repo, "topic")
        self.git(repo, "checkout", "-q", "main")
        return repo

    def mains(self, folder: Path, argv: list[str], into: Path, with_files: bool = True) -> dict:
        command = typed_command.read(argv)
        location = replay.locate(folder, command)
        if isinstance(location, str):
            return {"refused": location}
        answer = {"location": {name: (str(value) if isinstance(value, Path) else value) for name, value in vars(location).items()}}
        answer["location"]["alternates"] = [str(path) for path in location.alternates]
        answer["location"]["work_tree"] = str(location.work_tree) if location.work_tree else None
        answer["location"]["folder_repository"] = str(location.folder_repository) if location.folder_repository else None
        held = replay.reproduce(location, into, command, with_files=with_files)
        if isinstance(held, str):
            return {**answer, "refused": held}
        text = lambda data: None if data is None else data.decode(errors="replace")
        entries = lambda found: [[text(mode), text(oid), text(stage)] for mode, oid, stage in found]
        answer["holding"] = {"files_before": held.files_before, "refs": held.refs, "symbolic_refs": held.symbolic_refs, "head": held.head,
                             "base": held.base, "index": [[text(path), entries(found)] for path, found in sorted(held.index.items())],
                             "state": [[name, text(data)] for name, data in held.state.items()]}
        done = replay.replay(held, command, ())
        if isinstance(done, str):
            return {**answer, "refused": done}
        answer["replayed"] = {
            "finished": done.finished, "said": done.said, "files": [list(file) for file in done.files], "files_after": done.files_after,
            "index": [[path, entries(before), entries(after)] for path, before, after in done.index], "refs": [list(ref) for ref in done.refs],
            "head": done.head, "state_left": list(done.state_left), "state_removed": list(done.state_removed), "stash_log": text(done.stash_log),
            "pseudo_refs": [list(pair) for pair in done.pseudo_refs], "output": list(done.output), "fetch_head": text(done.fetch_head),
            "exit_code": done.exit_code, "unchanged": done.unchanged}
        return answer

    def rusts(self, folder: Path, argv: list[str], into: Path, with_files: bool = True, version_unread: bool = False) -> dict:
        command = typed_command.read(argv)
        typed = {"sub": command.sub, "rest": list(command.rest), "git_dir": command.git_dir, "work_tree": command.work_tree,
                 "bare": command.bare, "flags": list(command.flags), "namespace": command.namespace,
                 "settings": [list(pair) for pair in command.settings], "locations": [list(pair) for pair in command.locations]}
        return self.probe({"step": "replay", "folder": str(folder), "into": str(into), "command": typed, "with_files": with_files, "signing": [],
                           "git_version_unread": version_unread})

    def pulled_folder(self) -> tuple[Path, Path]:
        ssh = self.root / "bin" / "fake-ssh"
        ssh.parent.mkdir()
        ssh.write_text(FAKE_SSH)
        ssh.chmod(0o755)
        reached = mock.patch.dict(os.environ, {"GIT_SSH_COMMAND": str(ssh)})
        reached.start()
        self.addCleanup(reached.stop)
        upstream = self.new_repo("upstream")
        self.write(upstream, "kept.txt", "one\ntwo\nthree\n")
        self.commit(upstream, "start")
        open_ = self.root / "open"
        subprocess.run(["git", "clone", "-q", str(upstream), str(open_)], check=True, capture_output=True, stdin=subprocess.DEVNULL)
        self.git(open_, "remote", "set-url", "origin", f"ssh://localhost{upstream}")
        for key, value in (("user.name", "Operator"), ("user.email", "operator@example.invalid"), ("commit.gpgsign", "false")):
            self.git(open_, "config", key, value)
        return upstream, open_

    def assert_pulls_alike(self, folder: Path, argv: list[str], known: set[str], version_unread: bool = False) -> dict:
        main_into, rust_into = self.root / "into-main", self.root / "into-rust"
        unread = mock.patch.object(git_version, "running", return_value=None) if version_unread else contextlib.nullcontext()
        with unread:
            main = self.mains(folder, argv, main_into)
        rust = self.rusts(folder, argv, rust_into, version_unread=version_unread)

        def normalized(answer: dict, into: Path) -> dict:
            made: dict[str, str] = {}
            text = json.dumps(answer).replace(str(into), "<into>")
            return json.loads(OBJECT_ID.sub(lambda found: found[0] if found[0] in known else made.setdefault(found[0], f"<made {len(made)}>"), text))
        main, rust = normalized(main, main_into), normalized(rust, rust_into)
        self.assertEqual(rust, main)
        return main

    def known_objects(self, *repos: Path) -> set[str]:
        return {line.split()[0] for repo in repos for line in self.git(repo, "rev-list", "--all", "--objects").splitlines() if line}

    def uncommitted_alike(self, folder: Path) -> list | None:
        main = working_tree.uncommitted_paths(folder)
        rust = self.probe({"step": "uncommitted", "folder": str(folder), "place": str(self.root / "place")})["paths"]
        self.assertEqual(rust, None if main is None else [path.decode(errors="replace") for path in main])
        return rust

    def converted_checkout(self, name: str, attributes: str = "", **config: str) -> Path:
        repo = self.new_repo(name, **config)
        if attributes:
            self.write(repo, ".gitattributes", attributes)
        self.write(repo, "a.txt", CONVERTED)
        self.commit(repo, "first")
        (repo / "a.txt").unlink()
        self.git(repo, "checkout", "--", "a.txt")
        held = (repo / "a.txt").read_bytes()
        time.sleep(0.02)
        (repo / "a.txt").write_bytes(held)
        if "filter" not in attributes:
            self.assertNotEqual(held, CONVERTED.encode(), name)
        return repo

    def assert_alike(self, folder: Path, argv: list[str], with_files: bool = True) -> dict:
        main_into, rust_into = self.root / "into-main", self.root / "into-rust"
        main = json.loads(json.dumps(self.mains(folder, argv, main_into, with_files)).replace(str(main_into), "<into>"))
        rust = json.loads(json.dumps(self.rusts(folder, argv, rust_into, with_files)).replace(str(rust_into), "<into>"))
        self.assertEqual(rust, main)
        if "refused" not in main:
            self.assertEqual((rust_into / "repo.git" / "config").read_text().replace(str(rust_into), "<into>"),
                             (main_into / "repo.git" / "config").read_text().replace(str(main_into), "<into>"))
        return main

    def test_a_merge_a_checkout_and_a_reset_change_the_copy_alike(self):
        repo = self.repository()
        self.assertTrue(self.assert_alike(repo, ["merge", "--ff-only", "topic"])["replayed"]["finished"])
        self.assertEqual(len(self.assert_alike(repo, ["checkout", "topic"])["replayed"]["files"]), 2)
        self.write(repo, "a.txt", "mine\n")
        self.write(repo, "untracked.txt", "kept\n")
        self.assertFalse(self.assert_alike(repo, ["checkout", "topic"])["replayed"]["finished"])
        self.assert_alike(repo, ["reset", "--hard", "topic"])

    def test_a_rebase_that_stops_on_a_conflict_leaves_the_same_state(self):
        repo = self.repository()
        self.write(repo, "a.txt", "one\nmain\n")
        self.commit(repo, "main edits")
        self.git(repo, "config", "user.name", "Operator")
        replayed = self.assert_alike(repo, ["rebase", "topic"])["replayed"]
        self.assertFalse(replayed["finished"])
        self.assertIn("rebase-merge", replayed["state_left"])

    def test_a_fetch_reads_the_same_without_a_remote_and_with_one_it_cannot_reach(self):
        repo = self.repository()
        self.assertEqual(self.assert_alike(repo, ["fetch"], with_files=False)["replayed"]["said"], replay.NO_REMOTE)
        self.git(repo, "remote", "add", "origin", str(self.repository("upstream")))
        self.git(repo, "config", "branch.main.remote", "origin")
        self.git(repo, "config", "branch.main.merge", "refs/heads/main")
        self.assertFalse(self.assert_alike(repo, ["fetch", "origin"], with_files=False)["replayed"]["finished"])

    def test_refusals_match_for_a_sparse_folder_and_logs_past_their_budget(self):
        repo = self.repository()
        self.git(repo, "config", "core.sparseCheckout", "true")
        self.assertIn("only part of its files", self.assert_alike(repo, ["checkout", "topic"])["refused"])
        self.git(repo, "config", "core.sparseCheckout", "false")
        for number in range(5):
            (repo / ".git" / "logs" / "refs" / "heads" / f"big{number}").write_bytes(b"x" * LOG_BYTES)
        self.assertEqual(self.assert_alike(repo, ["checkout", "topic"])["refused"], "the repository's refs could not be copied")

    def test_a_checkout_below_the_top_copies_the_whole_index_where_main_copies_its_folders_alone(self):
        repo = self.repository()
        self.write(repo, "lib/c.txt", "c\n")
        self.commit(repo, "lib on main")
        below = repo / "lib"
        main = self.mains(below, ["checkout", "topic"], self.root / "into-main")
        rust = self.rusts(below, ["checkout", "topic"], self.root / "into-rust")
        self.assertEqual(rust["location"], main["location"])
        self.assertEqual(rust["location"]["prefix"], "lib/")
        self.assertEqual([path for path, _ in main["holding"]["index"]], ["c.txt"])
        self.assertEqual([path for path, _ in rust["holding"]["index"]], ["a.txt", "lib/c.txt"])
        self.assertFalse(main["replayed"]["finished"])
        self.assertTrue(rust["replayed"]["finished"], rust["replayed"]["output"])
        self.assertEqual(rust["replayed"]["head"], "ref: refs/heads/topic")

    def test_a_working_tree_apart_from_its_repository(self):
        repo = self.repository()
        apart = self.root / "apart"
        apart.mkdir()
        (apart / "a.txt").write_text("one\ntwo\n")
        argv = [f"--git-dir={repo / '.git'}", f"--work-tree={apart}", "checkout", "topic"]
        self.assertFalse(self.assert_alike(self.root, argv)["location"]["writable"])

    def test_pulls_replay_alike(self):
        upstream, open_ = self.pulled_folder()
        self.write(upstream, "new.txt", "new\n")
        self.commit(upstream, "upstream moves")
        known = self.known_objects(upstream, open_)
        self.assertTrue(self.assert_pulls_alike(open_, ["pull"], known)["replayed"]["finished"])
        self.assertTrue(self.assert_pulls_alike(open_, ["pull", "--rebase", "origin", "main"], known)["replayed"]["finished"])
        self.write(open_, "local.txt", "local\n")
        self.commit(open_, "local moves")
        known = self.known_objects(upstream, open_)
        refused = self.assert_pulls_alike(open_, ["pull", "--ff-only"], known)["replayed"]
        self.assertFalse(refused["finished"])
        self.assertIn("Not possible to fast-forward", refused["output"][1])
        self.assertTrue(self.assert_pulls_alike(open_, ["pull", "--no-rebase"], known)["replayed"]["finished"])
        self.git(open_, "config", "pull.rebase", "true")
        self.assertTrue(self.assert_pulls_alike(open_, ["pull"], known)["replayed"]["finished"])
        self.assertEqual(self.assert_pulls_alike(open_, ["pull"], known, version_unread=True)["refused"],
                         "the version of git could not be read")

    def test_the_change_check_reads_files_as_git_converts_them(self):
        cases = {"autocrlf": ({"core__autocrlf": "true"}, "", []), "eol": ({}, "*.txt text eol=crlf\n", []),
                 "ident": ({}, "*.txt ident\n", []),
                 "filter": ({"filter__same__clean": "cat", "filter__same__smudge": "cat"}, "*.txt filter=same\n", ["a.txt"])}
        for name, (config, attributes, changed) in cases.items():
            with self.subTest(case=name):
                repo = self.converted_checkout(f"converted-{name}", attributes, **config)
                self.assertEqual(self.uncommitted_alike(repo), changed)
                self.assert_alike(repo, ["checkout", "-b", "side"])
        global_settings = self.root / "global.gitconfig"
        global_settings.write_text("[core]\n\tautocrlf = true\n")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_settings)}):
            repo = self.converted_checkout("converted-globally")
            self.assertEqual(self.uncommitted_alike(repo), [])
            self.assert_alike(repo, ["checkout", "-b", "side"])

    def test_the_change_check_reads_a_submodule_off_its_commit_and_the_global_ignore_file(self):
        repo, inner = self.repository(), self.new_repo("inner")
        self.write(inner, "x.txt", "x\n")
        self.commit(inner, "inner")
        self.git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner), "sub")
        self.commit(repo, "with a submodule")
        self.assertEqual(self.uncommitted_alike(repo), [])
        for key, value in (("user.name", "Operator"), ("user.email", "operator@example.invalid"), ("commit.gpgsign", "false")):
            self.git(repo / "sub", "config", key, value)
        self.write(repo / "sub", "y.txt", "y\n")
        self.commit(repo / "sub", "moves on")
        self.assertEqual(self.uncommitted_alike(repo), ["sub"])
        xdg = self.root / "xdg"
        self.write(xdg, "git/ignore", "*.log\n")
        self.write(repo, "build.log", "noise\n")
        self.write(repo, "notes.md", "mine\n")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
            self.assertEqual(self.uncommitted_alike(repo), ["notes.md", "sub"])

    def test_the_holding_folder_refuses_and_clears_as_main_does(self):
        repo = self.repository()
        cases = {"empty": lambda into: None, "foreign": lambda into: (into / "notes.txt").write_text("x"),
                 "unlinked": lambda into: self.new_repo(str((into / "work").relative_to(self.root))),
                 "saw's own": lambda into: replay.reproduce(replay.locate(repo, typed_command.read(["checkout", "topic"])), into,
                                                            typed_command.read(["checkout", "topic"]), with_files=False)}
        for name, fill in cases.items():
            with self.subTest(case=name):
                main_into, rust_into = self.root / f"{name}-main", self.root / f"{name}-rust"
                for into in (main_into, rust_into):
                    into.mkdir()
                    fill(into)
                main = {"in_a_repository": holding_directory.in_a_repository(main_into) or None,
                        "holds_other_files": holding_directory.holds_other_files(main_into) or None,
                        "overlaps": holding_directory.overlaps(main_into, [repo]) or None,
                        "clear": holding_directory.clear(main_into) or None}
                rust = self.probe({"step": "holding", "into": str(rust_into), "places": [str(repo)]})
                self.assertEqual(rust, main)
                self.assertEqual(sorted(os.listdir(rust_into)), sorted(os.listdir(main_into)))
        inside = repo / "holding"
        rust = self.probe({"step": "holding", "into": str(inside), "places": [str(repo)]})
        self.assertEqual((rust["in_a_repository"], rust["overlaps"]),
                         (holding_directory.in_a_repository(inside), holding_directory.overlaps(inside, [repo])))


if __name__ == "__main__":
    unittest.main()
