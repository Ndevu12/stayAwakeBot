"""saw-platform reads what git would execute for a repository exactly as main reads it: its configured commands,
its hooks, the files its settings include, its worktrees and its submodules, on real repositories."""
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from stayawake.lib.git.exec_surface import read_exec_surface
from tests.support.git_exec_cases import EVERY_KIND_OF_COMMAND, surface_request, write_git_exec_case, write_settings
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

_FILE_PROTOCOL = ("-c", "protocol.file.allow=always")


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class ExecSurfaceReadsAsMainReads(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-platform", "exec_surface_probe")

    def read(self, *trees: Path) -> list:
        """Read each tree with main and with the probe, and require the same surfaces. Takes the trees. Returns
        main's surfaces in the probe's form."""
        main = [None if (surface := read_exec_surface(tree)) is None else surface_request(surface) for tree in trees]
        folders = {"empty_hooks": str(self.root / "saw" / "hooks"), "neutral": str(self.root / "saw" / "neutral" / "dir")}
        requests = "\n".join(json.dumps({**folders, "work_tree": str(tree)}) for tree in trees)
        lines = subprocess.run([str(self.tool)], input=requests, capture_output=True, text=True, check=True).stdout
        self.assertEqual([json.loads(line) for line in lines.splitlines()], main)
        return main

    def committed_repo(self, name: str) -> Path:
        repo = self.new_repo(name)
        self.write(repo, "README.md", "readme\n")
        self.commit(repo, "init")
        return repo

    def hook(self, folder: Path, name: str, mode: int = 0o755) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("#!/bin/sh\necho hook\n")
        (folder / name).chmod(mode)

    def test_a_plain_repository_and_folders_that_are_no_repository(self):
        plain = self.committed_repo("plain")
        nothing = self.owned(self.root / "nothing")
        nothing.mkdir()
        pointing_nowhere = self.owned(self.root / "pointing_nowhere")
        self.write(pointing_nowhere, ".git", "gitdir: ../no-such-git-dir\n")
        found = self.read(plain, nothing, pointing_nowhere)
        self.assertEqual(found[1:], [None, None])
        self.assertEqual(found[0]["git_dirs"], [str(plain / ".git")])

    def test_hooks_present_absent_not_runnable_and_from_a_configured_folder(self):
        default = self.committed_repo("default-hooks")
        hooks = default / ".git" / "hooks"
        self.hook(hooks, "pre-commit")
        self.hook(hooks, "post-merge", 0o644)
        self.hook(hooks, "pre-push.local")
        self.hook(hooks, "not-a-hook")
        (hooks / "update").mkdir()
        inside = self.committed_repo("hooks-inside")
        self.hook(inside / "tracked-hooks", "pre-commit")
        self.hook(inside / ".git" / "hooks", "post-checkout")
        self.git(inside, "config", "core.hooksPath", "tracked-hooks")
        outside = self.committed_repo("hooks-outside")
        self.hook(self.root / "elsewhere-hooks", "pre-push")
        self.git(outside, "config", "core.hooksPath", str(self.root / "elsewhere-hooks"))
        emptied = self.committed_repo("hooks-emptied")
        self.git(emptied, "config", "core.hooksPath", "")
        missing = self.committed_repo("hooks-missing")
        shutil.rmtree(missing / ".git" / "hooks")
        found = self.read(default, inside, outside, emptied, missing)
        runs = {hook["name"]: hook["runs"] for hook in found[0]["hooks"]}
        self.assertEqual(runs, {"pre-commit": True, "post-merge": False, "pre-push.local": True, "update": False})

    def test_includes_conditional_looping_missing_deep_and_opened_elsewhere(self):
        repo = self.committed_repo("includes")
        git = repo / ".git"
        write_settings(git / "extra.cfg", "[core]\n\tpager = sh ./extra-pager.sh\n")
        write_settings(git / "cond.cfg", "[diff \"c\"]\n\ttextconv = sh ./cond.sh\n")
        write_settings(git / "branch.cfg", "[core]\n\teditor = sh ./branch-editor.sh\n")
        write_settings(git / "a.cfg", "[include]\n\tpath = b.cfg\n[alias]\n\ta = !sh a\n")
        write_settings(git / "b.cfg", "[include]\n\tpath = a.cfg\n[alias]\n\tb = !sh b\n")
        for level in range(12):
            write_settings(git / f"d{level}.cfg", f"[include]\n\tpath = d{level + 1}.cfg\n[alias]\n\td{level} = !sh d\n")
        os.makedirs(self.root / "elsewhere" / "sub")
        os.symlink(self.root / "elsewhere" / "sub", git / "linkdir")
        write_settings(git / "real.cfg", "[core]\n\tsshCommand = sh ./as-written.sh\n")
        write_settings(self.root / "elsewhere" / "real.cfg", "[core]\n\tsshCommand = sh ./as-opened.sh\n")
        write_settings(git / "config", f"[include]\n\tpath = extra.cfg\n\tpath = missing.cfg\n\tpath = a.cfg\n\tpath = d0.cfg\n"
                                       f"\tpath = linkdir/../real.cfg\n\tpath = %(prefix)/no-such.cfg\n"
                                       f"[includeIf \"gitdir:{git}/\"]\n\tpath = cond.cfg\n"
                                       f"[includeIf \"onbranch:main\"]\n\tpath = branch.cfg\n"
                                       f"[includeIf \"onbranch:other\"]\n\tpath = ~/no-such-saw-include.cfg\n")
        found = self.read(repo)[0]
        self.assertIn("sh ./as-opened.sh", [command["command"] for command in found["commands"]])
        self.assertTrue(any("includes nest deeper" in line for line in found["unexamined"]))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads every file")
    def test_a_settings_file_that_cannot_be_read_is_noted(self):
        repo = self.committed_repo("unreadable")
        locked = write_settings(repo / ".git" / "locked.cfg", "[core]\n\tpager = sh ./locked.sh\n")
        write_settings(repo / ".git" / "config", "[include]\n\tpath = locked.cfg\n[core]\n\teditor = sh ./ok.sh\n")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o644)
        found = self.read(repo)[0]
        self.assertTrue(any(line.startswith(f"{locked}: ") for line in found["unexamined"]))

    def test_a_git_pointer_file_and_a_pointer_to_a_file(self):
        pointed = self.owned(self.root / "pointed")
        subprocess.run(["git", "init", "-q", "--separate-git-dir", str(self.root / "kept.git"), str(pointed)],
                       check=True, capture_output=True, stdin=subprocess.DEVNULL)
        write_settings(self.root / "kept.git" / "config", "[core]\n\tpager = sh ./pointed.sh\n")
        self.hook(self.root / "kept.git" / "hooks", "pre-commit")
        self.git(pointed, "-c", "user.name=T", "-c", "user.email=t@t.test", "commit", "-q", "--allow-empty", "-m", "one")
        self.git(pointed, "worktree", "add", "-q", str(self.root / "pointed-linked"))
        to_a_file = self.owned(self.root / "to-a-file")
        self.write(to_a_file, "plain-file", "x\n")
        self.write(to_a_file, ".git", "gitdir: plain-file\n")
        found = self.read(pointed, to_a_file, self.root / "pointed-linked")
        self.assertEqual(found[0]["git_dir"], str(self.root / "kept.git"))
        self.assertEqual(found[1]["unexamined"], [f"{to_a_file / 'plain-file'}: not a directory"])
        self.assertTrue(any("main working tree" in line for line in found[2]["unexamined"]))

    def test_linked_worktrees_with_their_own_settings_and_one_whose_tree_is_gone(self):
        repo = self.committed_repo("main-tree")
        self.git(repo, "config", "extensions.worktreeConfig", "true")
        self.git(repo, "worktree", "add", "-q", str(self.root / "linked"))
        self.git(repo, "worktree", "add", "-q", str(self.root / "gone"))
        shutil.rmtree(self.root / "gone")
        self.git(repo, "config", "--worktree", "core.pager", "sh ./main-pager.sh")
        self.git(self.root / "linked", "config", "--worktree", "core.editor", "sh ./linked-editor.sh")
        self.hook(repo / ".git" / "hooks", "post-checkout")
        found = self.read(repo, self.root / "linked")
        keys = {command["key"] for command in found[1]["commands"]}
        self.assertTrue({"core.pager", "core.editor"} <= keys)

    def test_submodules_kept_under_modules_by_pointer_and_nested(self):
        inner = self.committed_repo("inner")
        write_settings(inner / ".git" / "config", "[core]\n\tfsmonitor = sh ./inner-fsmon.sh\n")
        middle = self.committed_repo("middle")
        self.git(middle, *_FILE_PROTOCOL, "submodule", "add", "-q", str(inner), "deps/inner")
        self.commit(middle, "add inner")
        outer = self.committed_repo("outer")
        self.git(outer, *_FILE_PROTOCOL, "submodule", "add", "-q", str(middle), "middle")
        self.commit(outer, "add middle")
        self.git(outer, *_FILE_PROTOCOL, "submodule", "update", "-q", "--init", "--recursive")
        legacy = outer / "legacy"
        subprocess.run(["git", "init", "-q", str(legacy)], check=True, capture_output=True, stdin=subprocess.DEVNULL)
        write_settings(outer / ".gitmodules", "[submodule \"legacy\"]\n\tpath = legacy\n\turl = ./legacy\n")
        write_settings(legacy / ".git" / "config", "[core]\n\tsshCommand = sh ./legacy-ssh.sh\n")
        self.hook(outer / ".git" / "modules" / "middle" / "hooks", "pre-commit")
        nested = outer / ".git" / "modules" / "middle" / "modules" / "deps" / "inner"
        self.git(outer / "middle" / "deps" / "inner", "config", "--unset", "core.worktree")
        write_settings(nested / "config", "[core]\n\tpager = sh ./nested-pager.sh\n")
        found = self.read(outer, outer / "middle")
        self.assertGreaterEqual(len(found[0]["git_dirs"]), 4)

    def test_every_kind_of_configured_command_and_a_bare_repository(self):
        repo = self.committed_repo("commands")
        write_settings(repo / ".git" / "config", EVERY_KIND_OF_COMMAND)
        bare = self.owned(self.root / "bare.git")
        subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True, capture_output=True, stdin=subprocess.DEVNULL)
        write_settings(bare / "config", EVERY_KIND_OF_COMMAND + "[core]\n\thooksPath = bare-hooks\n")
        self.hook(bare / "bare-hooks", "pre-receive")
        found = self.read(repo, bare)
        self.assertGreaterEqual(len(found[0]["commands"]), 25)
        self.assertIsNotNone(found[1])

    def test_the_matcher_case_folder_git_refuses(self):
        repo, _ = write_git_exec_case(self.owned(self.root / "case"))
        write_settings(repo / ".git" / "config", EVERY_KIND_OF_COMMAND)
        found = self.read(repo)[0]
        self.assertTrue(found["hooks"])


if __name__ == "__main__":
    unittest.main()
