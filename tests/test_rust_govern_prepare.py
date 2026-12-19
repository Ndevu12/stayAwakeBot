"""The Rust `saw govern prepare` answers an incoming update exactly as main's does: the same document,
the same exit, the same state file in the holding folder, and the same status and held-command records,
for twin folders built the same way."""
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

SOURCE = Path(__file__).resolve().parents[1] / "src"
_LEFT_OUT = ("GIT_", "SAW_", "XDG_")
_LOADER = 'var _0x=[String.%s(127)];eval(_0x.join(""));\n' % samples.FROM_CHAR_CODE
_PACKED = "const s='%s';new Function(Buffer.from(s,'base64').toString())();\n" % base64.b64encode(
    random.Random(7).randbytes(4500)).decode()
_IDENTITY = {"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid", "GIT_COMMITTER_NAME": "a",
             "GIT_COMMITTER_EMAIL": "a@example.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
             "GIT_COMMITTER_DATE": "1700000000 +0000"}
_SCRATCH = re.compile(r"/[^\"]*?/saw-run-[^\"/]*/[^\"]*")
_MARKS = ("clean_mark", "applied_mark", "policy")


class Twin:
    """One sandbox: an origin, an open folder cloned from it and fetched after the origin moved on."""

    def __init__(self, root: Path, upstream_files: dict, folder_files: "dict | None" = None):
        self.root = root
        (root / "home").mkdir(parents=True)
        (root / "home" / ".gitconfig").write_text("", encoding="utf-8")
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
        return subprocess.run(["git", *args], cwd=cwd, env={**{name: value for name, value in os.environ.items() if not name.startswith(_LEFT_OUT)}, **self.env, **_IDENTITY}, check=True,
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
                              env={**{name: value for name, value in os.environ.items() if not name.startswith(_LEFT_OUT)}, **self.env, "PYTHONPATH": str(SOURCE)})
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
                    if key not in ("generated_at", "state_id", *_MARKS)}
            if "index" in kept and isinstance(kept["index"], list):
                kept["index"] = [[entry[0], sorted(entry[1]), sorted(entry[2])] for entry in kept["index"]]
            return kept
        if isinstance(value, list):
            return [self.normalised(item) for item in value]
        if isinstance(value, str):
            return _SCRATCH.sub("<copies>", value.replace(str(self.root), "<root>"))
        return value


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GovernPrepareAnswersAsMainDoes(unittest.TestCase):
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

    def test_a_clean_update_is_ready_to_apply(self):
        answer = self.same({"b.txt": "two\n"}, ["merge", "--ff-only", "origin/main"])
        self.assertEqual((answer["exit"], answer["state"]["releasable"]), (0, True))

    def test_an_infected_update_is_held(self):
        answer = self.same({"loader.js": _LOADER}, ["merge", "--ff-only", "origin/main"], extra=["--no-one-to-ask"])
        self.assertEqual(answer["document"]["scan"]["results"][0]["verdict"], "infected", answer)

    def test_a_file_that_runs_on_arrival_is_asked_about(self):
        answer = self.same({".husky/pre-commit": "npm test\n"}, ["merge", "--ff-only", "origin/main"])
        self.assertTrue(answer["state"]["asks"], answer)

    def test_a_checkout_and_a_reset_are_judged(self):
        self.same({"b.txt": "two\n"}, ["checkout", "-q", "-b", "topic", "origin/main"])
        self.same({"b.txt": "two\n"}, ["reset", "--hard", "origin/main"])

    def test_findings_the_folder_already_had_are_set_aside(self):
        self.same({"packed.js": _PACKED + "// changed\n"}, ["merge", "--ff-only", "origin/main"],
                  folder={"packed.js": _PACKED})

    def test_a_folder_saw_cannot_write_into_is_checked_and_left_to_the_user(self):
        self.same({"b.txt": "two\n"}, ["--work-tree=.", "merge", "--ff-only", "origin/main"])
        self.same({"loader.js": _LOADER}, ["--work-tree=.", "merge", "--ff-only", "origin/main"])

    def test_a_command_git_refuses_is_left_to_the_user(self):
        answer = self.same({"b.txt": "two\n"}, ["checkout", "no-such-branch"])
        self.assertEqual(answer["exit"], 2)

    def test_main_s_general_refusal_holds(self):
        self.same({"b.txt": "two\n"}, ["fetch", "--upload-pack=/bin/true"])
        self.same({"b.txt": "two\n"}, ["-c", "core.sshCommand=/usr/bin/ssh", "merge", "origin/main"])
        self.same({"b.txt": "two\n"}, ["rebase", "--exec", "true", "origin/main"])
        self.same({"b.txt": "two\n"}, ["pull"])

    def test_a_setting_running_a_folder_file_is_asked_about(self):
        self.same({"b.txt": "two\n"}, ["-c", "core.hooksPath=hooks", "merge", "origin/main"],
                  folder={"hooks/pre-commit": "true\n"})

    def test_every_holding_folder_refusal(self):
        def inside(twin):
            twin.into = twin.repo / "hold"
        self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=inside)

        def foreign(twin):
            twin.into.mkdir()
            (twin.into / "mine.txt").write_text("x")
        self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=foreign)

        def not_writable(twin):
            (twin.root / "locked").mkdir()
            (twin.root / "locked").chmod(0o500)
            self.addCleanup((twin.root / "locked").chmod, 0o700)
            twin.into = twin.root / "locked" / "hold"
        if os.geteuid() != 0:
            self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=not_writable)

    def test_a_busy_holding_folder(self):
        holds = []

        def busy(twin):
            twin.into.mkdir()
            lock = os.open(twin.into / ".saw-lock", os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            holds.append(lock)
        try:
            answer = self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=busy)
        finally:
            for lock in holds:
                os.close(lock)
        self.assertEqual(answer["document"]["outcome"], "busy")

    def test_a_command_that_brings_nothing(self):
        self.same({"b.txt": "two\n"}, ["worktree", "list"])
        self.same({"b.txt": "two\n"}, ["reset", "--hard", "HEAD"])
        self.same({"b.txt": "two\n"}, ["clone", "https://example.invalid/your-org/your-repo.git"])

    def test_names_the_platform_allows(self):
        self.same({"aux.txt": "two\n", "con/x.txt": "three\n"}, ["merge", "--ff-only", "origin/main"])
        if sys.platform.startswith("linux"):
            self.same({b"caf\xe9.txt": "two\n"}, ["merge", "--ff-only", "origin/main"])


if __name__ == "__main__":
    unittest.main()
