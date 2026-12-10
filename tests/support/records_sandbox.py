"""Builds the layouts the records comparisons run on: repositories, linked work trees, bare
repositories, links into a repository, cache folders inside and outside one, and a git that records
what it was asked."""
import json
import os
import subprocess
from pathlib import Path
from unittest import mock

from stayawake.lib.git import contexts
from stayawake.lib.git.run import real_git
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example


class RecordsSandbox(GitSandbox):
    """A git sandbox laid out for the records comparisons, with the records probe built."""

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

    def _in_a_removed_folder(self, name: str, action):
        back, folder = os.getcwd(), self.root / name
        folder.mkdir()
        os.chdir(folder)
        try:
            os.rmdir(folder)
            return action()
        finally:
            os.chdir(back)

    def _probe(self, case: dict) -> list:
        line = json.dumps({**case, "hooks": str(self.hooks), "neutral": str(self.neutral)})
        return json.loads(subprocess.run([str(self.tool)], input=line, capture_output=True, text=True,
                                         check=True).stdout)

