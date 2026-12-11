"""Runs one load, change and save of a repository's push record through main and through the Rust
probe, in a git sandbox with a cache folder of its own for each."""
import importlib
import io
import json
import os
import subprocess
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from stayawake.bots.security import push_record, records
from stayawake.lib.git import contexts
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")


class PushRecordSandbox(GitSandbox):
    """A git sandbox with the push record probe built and the two policies it names."""

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "push_record_probe")

    def setUp(self):
        super().setUp()
        self.hooks, self.neutral = self.root / "hooks", self.root / "neutral" / "dir"
        for name, folder in (("_hooks_dir", self.hooks), ("_neutral_dir", self.neutral)):
            folder.mkdir(parents=True)
            patcher = mock.patch.object(contexts, name, folder)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.inherited = dict(os.environ)
        self.git_dir = self.new_repo("checkout") / ".git"
        self.work = self.root / "work"
        self.work.mkdir()
        self.policies = dict(zip("ab", self._probe([{"op": "fingerprints", "work": str(self.work)}])[0]))

    def _probe(self, cases: list) -> list:
        lines = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                               text=True, check=True).stdout.splitlines()
        self.assertEqual(len(lines), len(cases))
        return [json.loads(line) for line in lines]

    def _env(self, cache: Path) -> dict:
        return {**self.inherited, "XDG_CACHE_HOME": str(cache)}

    def _where(self, cache: Path) -> Path:
        with mock.patch.dict(os.environ, self._env(cache), clear=True):
            return push_record.record_path(self.git_dir)

    def _seed(self, cache: Path, text: "str | bytes | None", link: bool = False) -> None:
        if text is None:
            return
        where = self._where(cache)
        where.parent.mkdir(parents=True, exist_ok=True)
        target = cache / "elsewhere.json" if link else where
        target.write_bytes(text if isinstance(text, bytes) else text.encode())
        if link:
            where.symlink_to(target)

    def _main_cycle(self, cache: Path, case: dict) -> dict:
        policy, said, refused = self.policies.get(case["policy"]), [], []
        reading = records.read_text

        def read_text(where):
            try:
                return reading(where)
            except records.NotKept as not_kept:
                refused.append(str(not_kept))
                raise

        records._told.clear()
        with mock.patch.dict(os.environ, self._env(cache), clear=True), redirect_stderr(io.StringIO()), \
                mock.patch.object(records, "read_text", read_text), \
                mock.patch.object(records, "_tell_once", lambda: said.append(records.NOT_KEPT)), git_run.one_pass():
            record = push_record.load(self.git_dir, policy or "no policy has this name")
            if policy is None:
                record.policy, record.verified = None, set()
            loaded, verified = self._form(record), len(record.verified)
            record.pending = case.get("pending", record.pending)
            record.unlisted = case.get("unlisted", record.unlisted)
            for path, oid in case.get("mark", []) if policy else []:
                record.mark_verified(path, oid)
            saved = record.save() if case.get("save") else None
        if saved is False:
            saved = ["not kept", said[0]] if said else ["not written"]
        return {"path": str(record.where.relative_to(cache)), "loaded": loaded, "verified": verified,
                "problem": ["not kept", refused[0]] if refused else None, "saved": saved,
                "verified_after": len(record.verified)}

    def _form(self, record) -> str:
        return json.dumps({"policy": record.policy, "verified": sorted(record.verified), "pending": record.pending,
                           "unlisted": record.unlisted})

    def _rust_cycle(self, cache: Path, case: dict) -> dict:
        rust = self._probe([{**case, "op": "cycle", "git_dir": str(self.git_dir), "inherited": self._env(cache),
                             "hooks": str(self.hooks), "neutral": str(self.neutral), "work": str(self.work)}])[0]
        rust["path"] = str(Path(rust["path"]).relative_to(cache))
        return rust

    def _compare(self, name: str, case: dict, seed=None, link: bool = False, cache: str = "cache",
                 louder: "list | None" = None) -> dict:
        main_cache, rust_cache = self.root / "main" / name / cache, self.root / "rust" / name / cache
        for each in (main_cache, rust_cache):
            each.mkdir(parents=True, exist_ok=True)
            self._seed(each, seed, link)
        main, rust = self._main_cycle(main_cache, case), self._rust_cycle(rust_cache, case)
        main_problem, rust_problem = main.pop("problem"), rust.pop("problem")
        self.assertEqual((rust_problem, main_problem), (louder, None) if louder else (main_problem, main_problem))
        self.assertEqual(rust, main)
        main_file, rust_file = self._where(main_cache), self._where(rust_cache)
        self.assertEqual(rust_file.read_bytes() if rust_file.is_file() else None,
                         main_file.read_bytes() if main_file.is_file() else None)
        return {**main, "problem": rust_problem}

    def _where_named(self, cache: Path, git_dir: Path) -> Path:
        with mock.patch.dict(os.environ, self._env(cache), clear=True):
            return push_record.record_path(git_dir)
