"""Twin sandboxes for comparing `saw govern apply` and `saw govern verdict` with main's: each twin is
prepared by its own build, then applied, and the open folder, the records and the ledger are read
back the same way for both."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from tests.support.govern_prepare_twins import IDENTITY, LEFT_OUT, MARKS, SOURCE, GovernPrepareTwins, Twin

KEYED_BY_POLICY = re.compile(r"\b([0-9a-f]{40}|[0-9a-f]{64}):[^\"\s]+")
STATE_FILES = ("HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "MERGE_MSG", "AUTO_MERGE", "index.lock")
OWN_RECORDS = ("status", "held")
OBJECT_ID = re.compile(r"\b[0-9a-f]{40}\b")
WHEN = re.compile(r"> \d{9,10} [+-]\d{4}\t")


def undated(value):
    """Set aside the object ids and dates in an answer."""
    if isinstance(value, dict):
        return {undated(key): undated(item) for key, item in value.items()}
    if isinstance(value, list):
        return [undated(item) for item in value]
    return WHEN.sub("> <when>\t", OBJECT_ID.sub("<id>", value)) if isinstance(value, str) else value


class ApplyTwin(Twin):
    """A twin that also applies the checked update and reads back what changed, its commands run
    with one fixed identity and date."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.env.update(IDENTITY)

    def run(self, program: list, action: str, extra: list) -> dict:
        done = subprocess.run([*program, "govern", action, "--json", "--repo", str(self.repo), *extra], cwd=self.repo,
                              capture_output=True, timeout=300,
                              env={**{name: value for name, value in os.environ.items() if not name.startswith(LEFT_OUT)},
                                   **self.env, "PYTHONPATH": str(SOURCE)})
        return {"exit": done.returncode, "document": self.normalised(json.loads(done.stdout))}

    def apply(self, program: list, extra: "list | None" = None) -> dict:
        answer = self.run(program, "apply", ["--into", str(self.into), *(extra or [])])
        answer.update(folder=self.folder(), status=self.records("status"), ledger=self.ledger())
        return answer

    def verdict(self, program: list) -> dict:
        return self.run(program, "verdict", [])

    def recorded(self, key: str) -> str:
        return json.loads((self.into / "state.json").read_text())[key]

    def marks(self) -> dict:
        state = json.loads((self.into / "state.json").read_text())
        return {key: state.get(key) for key in MARKS}

    def mark(self, marks: dict) -> None:
        """Name in the recorded check the policy main's check named, the marks a test build of the
        rebuild leaves out."""
        path = self.into / "state.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **marks}))

    def folder(self) -> dict:
        files = {}
        for path in sorted(self.repo.rglob("*")):
            rel = path.relative_to(self.repo).as_posix()
            if rel == ".git" or rel.startswith(".git/"):
                continue
            if path.is_symlink():
                files[rel] = ["link", os.readlink(path)]
            elif path.is_file():
                files[rel] = [oct(path.lstat().st_mode), path.read_bytes().decode(errors="replace")]
            else:
                files[rel] = ["folder"]
        git_dir = self.repo / ".git"
        state = {name: (git_dir / name).read_bytes().decode(errors="replace")
                 for name in STATE_FILES if (git_dir / name).is_file()}
        stash = git_dir / "logs" / "refs" / "stash"
        if stash.is_file():
            state["stash"] = stash.read_text()
        return self.normalised({"files": files, "index": self.git(self.repo, "ls-files", "-s"),
                                "refs": self.git(self.repo, "for-each-ref", "--format=%(objectname) %(refname) %(symref)"),
                                "state": state, "left": sorted(path.name for path in git_dir.glob("*.saw*"))})

    def ledger(self) -> dict:
        found = {}
        for place in ("state", "cache", "config"):
            folder = self.root / place
            for path in sorted(folder.rglob("*.json")) if folder.is_dir() else []:
                rel = path.relative_to(self.root).as_posix()
                if any(f"/govern/{kind}/" in rel for kind in OWN_RECORDS):
                    continue
                found[rel] = self.without_policy(json.loads(path.read_text()))
        return found

    def without_policy(self, value):
        if isinstance(value, dict):
            return {self.without_policy(key): self.without_policy(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.without_policy(item) for item in value]
        return self.normalised(KEYED_BY_POLICY.sub(r"\1:<policy>", value)) if isinstance(value, str) else value


class GovernApplyTwins(GovernPrepareTwins):
    """Runs the same steps on a main twin and a Rust twin and asks for the same answers."""

    def apply_twins(self, upstream: dict, folder: "dict | None" = None):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        base = Path(os.path.realpath(made.name))
        return ApplyTwin(base / "main", upstream, folder), ApplyTwin(base / "rust", upstream, folder)

    def same_steps(self, upstream: dict, prepare: "list | None", steps, folder: "dict | None" = None,
                   before=None, after_prepare=None, dated: bool = False) -> list:
        """Run the steps on both twins and compare each answer. A replay dates the commits it makes
        when it runs, seconds apart in the two twins: `dated` compares such answers with object ids
        and dates set aside, every file, mode, index path, ref name and state file still compared."""
        mains, rusts = self.apply_twins(upstream, folder)
        answers, marks = [], {}
        for twin, program in ((mains, self.main), (rusts, self.saw)):
            if before:
                before(twin)
            if prepare is not None:
                prepared = twin.prepare(program, prepare, [])
                self.assertTrue(prepared["state"], prepared)
                marks = marks or twin.marks()
                twin.mark(marks)
            if after_prepare:
                after_prepare(twin)
            answers.append([step(twin, program) for step in steps])
        for step, (main, rust) in enumerate(zip(*answers)):
            if dated:
                main, rust = undated(main), undated(rust)
            self.assertEqual(rust, main, f"step {step}")
        return answers[0]
