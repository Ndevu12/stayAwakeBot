"""Twin sandboxes for comparing `saw govern prepare` with main's: an origin, an open folder cloned
from it, and the comparison helpers both parity tests share."""
import base64
import fcntl
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.rust_probe import built_program

SOURCE = Path(__file__).resolve().parents[2] / "src"
LEFT_OUT = ("GIT_", "SAW_", "XDG_", "SSH_")
LOADER = 'var _0x=[String.%s(127)];eval(_0x.join(""));\n' % samples.FROM_CHAR_CODE
PACKED = "const s='%s';new Function(Buffer.from(s,'base64').toString())();\n" % base64.b64encode(
    random.Random(7).randbytes(4500)).decode()
IDENTITY = {"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid", "GIT_COMMITTER_NAME": "a",
             "GIT_COMMITTER_EMAIL": "a@example.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
             "GIT_COMMITTER_DATE": "1700000000 +0000"}
OPERATOR_IDENTITY = "[user]\n\tname = a\n\temail = a@example.invalid\n"
SCRATCH = re.compile(r"/[^\"]*?/saw-run-[^\"/]*/[^\"]*")
MARKS = ("clean_mark", "applied_mark", "policy")
FAKE_SSH = '#!/bin/sh\nfor last; do :; done\nexec sh -c "git ${last#git-}"\n'



class Twin:
    """One sandbox: an origin, an open folder cloned from it and fetched after the origin moved on."""

    def __init__(self, root: Path, upstream_files: dict, folder_files: "dict | None" = None):
        self.root = root
        (root / "home").mkdir(parents=True)
        (root / "home" / ".gitconfig").write_text(OPERATOR_IDENTITY, encoding="utf-8")
        self.env = dict(HOME=str(root / "home"), XDG_STATE_HOME=str(root / "state"), XDG_CACHE_HOME=str(root / "cache"),
                        XDG_CONFIG_HOME=str(root / "config"), GIT_CONFIG_NOSYSTEM="1")
        origin, seed, self.repo = root / "origin.git", root / "seed", root / "repo"
        self.git(root, "init", "-q", "--bare", "-b", "main", str(origin))
        self.git(root, "init", "-q", "-b", "main", str(seed))
        self.write(seed, {"a.txt": "one\n", **(folder_files or {})})
        self.git(seed, "add", "-A")
        self.git(seed, "commit", "-qm", "first")
        self.git(seed, "remote", "add", "origin", str(origin))
        self.git(seed, "push", "-q", "origin", "main")
        self.git(root, "clone", "-q", str(origin), str(self.repo))
        self.write(seed, upstream_files)
        self.git(seed, "add", "-A")
        self.git(seed, "commit", "-qm", "second")
        self.git(seed, "push", "-q", "origin", "main")
        self.git(self.repo, "fetch", "-q")
        self.into = root / "hold"

    def git(self, cwd: Path, *args: str) -> str:
        return subprocess.run(["git", *args], cwd=cwd, env={**{name: value for name, value in os.environ.items() if not name.startswith(LEFT_OUT)}, **self.env, **IDENTITY}, check=True,
                              capture_output=True).stdout.decode()

    @staticmethod
    def write(folder: Path, files: dict) -> None:
        for name, content in files.items():
            path = folder / os.fsdecode(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def prepare(self, program: list, args: list, extra: list) -> dict:
        done = subprocess.run([*program, "govern", "prepare", "--json", "--repo", str(self.repo), "--into", str(self.into),
                               "--tool", "git", *extra, "--", *args], cwd=self.repo, capture_output=True, timeout=300,
                              env={**{name: value for name, value in os.environ.items() if not name.startswith(LEFT_OUT)}, **self.env, "PYTHONPATH": str(SOURCE)})
        state = self.into / "state.json"
        return {"exit": done.returncode, "document": self.normalised(json.loads(done.stdout)),
                "state": self.normalised(json.loads(state.read_text())) if state.is_file() else None,
                "records": {kind: self.records(kind) for kind in ("status", "held")}}

    def records(self, kind: str) -> list:
        folder = self.root / "state" / "saw" / "govern" / kind
        found = []
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            body = json.loads(path.read_text())
            body.pop("at", None)
            found.append(self.normalised(body))
        return found

    def normalised(self, value):
        if isinstance(value, dict):
            kept = {key: self.normalised(item) for key, item in value.items()
                    if key not in ("generated_at", "state_id", *MARKS)}
            if "index" in kept and isinstance(kept["index"], list):
                kept["index"] = [[entry[0], sorted(entry[1]), sorted(entry[2])] for entry in kept["index"]]
            return kept
        if isinstance(value, list):
            return [self.normalised(item) for item in value]
        if isinstance(value, str):
            return SCRATCH.sub("<copies>", value.replace(str(self.root), "<root>"))
        return value


class GovernPrepareTwins(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.saw = [str(built_program("saw-cli", "saw"))]
        cls.main = [sys.executable, "-m", "stayawake"]

    def twins(self, upstream: dict, folder: "dict | None" = None):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        base = Path(os.path.realpath(made.name))
        return Twin(base / "main", upstream, folder), Twin(base / "rust", upstream, folder)

    def same(self, upstream: dict, args: list, folder: "dict | None" = None, extra: "list | None" = None,
             before=None) -> dict:
        mains, rusts = self.twins(upstream, folder)
        for twin in (mains, rusts):
            if before:
                before(twin)
        main = mains.prepare(self.main, args, extra or [])
        rust = rusts.prepare(self.saw, args, extra or [])
        self.assertEqual(rust, main)
        return main

    def same_for_each(self, upstream: dict, commands: list, folder: "dict | None" = None, extra: "list | None" = None,
                      before=None) -> list:
        mains, rusts = self.twins(upstream, folder)
        answers = []
        for twin in (mains, rusts):
            if before:
                before(twin)
        for args in commands:
            main = mains.prepare(self.main, args, extra or [])
            rust = rusts.prepare(self.saw, args, extra or [])
            self.assertEqual(rust, main, args)
            answers.append(main)
        return answers
