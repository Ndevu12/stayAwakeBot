"""Runs one load, mark and save of a record of trees checked clean through main and through the Rust
probe, in a git sandbox with a cache folder of its own for each."""
import importlib
import io
import json
import os
import subprocess
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from stayawake.bots.security import clean_ledger, hookscript, records
from stayawake.lib.git import contexts
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")
COMMIT = "c" * 40


class CleanTreesSandbox(GitSandbox):
    """A git sandbox with the clean trees probe built, the key it makes, and repositories to mark."""

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "clean_trees_probe")

    def setUp(self):
        super().setUp()
        self.hooks, self.neutral = self.root / "hooks", self.root / "neutral" / "dir"
        for name, folder in (("_hooks_dir", self.hooks), ("_neutral_dir", self.neutral)):
            folder.mkdir(parents=True)
            patcher = mock.patch.object(contexts, name, folder)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.inherited = dict(os.environ)
        self.work = self.root / "work"
        self.work.mkdir()
        self.key = self._probe([{"op": "key", "commit": COMMIT, "work": str(self.work)}])[0]
        self.repos = {name: self.new_repo(f"repos/{name}") for name in ("one", "two", "three")}
        self.gone = os.path.realpath(self.root / "gone")

    def _probe(self, cases: list) -> list:
        lines = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                               text=True, check=True).stdout.splitlines()
        self.assertEqual(len(lines), len(cases))
        return [json.loads(line) for line in lines]

    def _env(self, cache: Path) -> dict:
        return {**self.inherited, "XDG_CACHE_HOME": str(cache)}

    def _where(self, cache: Path, which: str) -> Path:
        with mock.patch.dict(os.environ, self._env(cache), clear=True):
            return hookscript.cache_path() if which == "scan-cache" else hookscript.settings_scan_path()

    def _seed(self, cache: Path, which: str, text: "str | bytes | None", link: bool) -> None:
        if text is None:
            return
        where = self._where(cache, which)
        where.parent.mkdir(parents=True, exist_ok=True)
        target = cache / "elsewhere.json" if link else where
        target.write_bytes(text if isinstance(text, bytes) else text.encode())
        if link:
            where.symlink_to(target)

    def _main_cycle(self, cache: Path, case: dict) -> dict:
        said, refused, written, saved = [], [], [], True
        reading, replacing = records.read_text, records.replace

        def read_text(where):
            try:
                return reading(where)
            except records.NotKept as not_kept:
                refused.append(str(not_kept))
                raise

        def replace(where, text, **how):
            written.append(replacing(where, text, **how))
            return written[-1]

        records._told.clear()
        remember = clean_ledger.remember if case["which"] == "scan-cache" else clean_ledger.remember_settings_scan
        with mock.patch.dict(os.environ, self._env(cache), clear=True), redirect_stderr(io.StringIO()), \
                mock.patch.object(records, "read_text", read_text), mock.patch.object(records, "replace", replace), \
                mock.patch.object(records, "_tell_once", lambda: said.append(records.NOT_KEPT)), git_run.one_pass():
            try:
                for root, how in case["marks"]:
                    if how in ("clean", "not clean"):
                        remember(Path(root), self.key if how == "clean" else "")
            except OSError:
                saved = ["not written"]
            holds = [clean_ledger.scanned_clean(Path(root), self.key) for root in case.get("asks", [])]
        if said:
            saved = ["not kept", said[0]]
        elif False in written:
            saved = ["not written"]
        return {"problem": ["not kept", refused[0]] if refused else None, "saved": saved, "holds": holds}

    def _compare(self, name: str, case: dict, seed=None, link: bool = False, cache: str = "cache",
                 louder: "list | None" = None) -> dict:
        main_cache, rust_cache = self.root / "main" / name / cache, self.root / "rust" / name / cache
        for each in (main_cache, rust_cache):
            each.mkdir(parents=True, exist_ok=True)
            self._seed(each, case["which"], seed, link)
        main = self._main_cycle(main_cache, case)
        rust = self._probe([{**case, "op": "cycle", "inherited": self._env(rust_cache), "hooks": str(self.hooks),
                             "neutral": str(self.neutral), "work": str(self.work), "commit": COMMIT}])[0]
        main_problem, rust_problem = main.pop("problem"), rust.pop("problem")
        self.assertEqual((rust_problem, main_problem), (louder, None) if louder else (main_problem, main_problem))
        found = {"marked": rust.pop("marked"), "written": rust.pop("written")}
        self.assertEqual(rust, main)
        main_file, rust_file = self._where(main_cache, case["which"]), self._where(rust_cache, case["which"])
        self.assertEqual(rust_file.read_bytes() if rust_file.exists() else None,
                         main_file.read_bytes() if main_file.exists() else None)
        if main_file.exists():
            self.assertEqual(rust_file.stat().st_mode & 0o777, main_file.stat().st_mode & 0o777)
        return {**main, **found, "problem": rust_problem}
