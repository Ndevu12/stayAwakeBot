"""saw-platform keeps and releases a run's scratch folder exactly as main does."""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.rust_probe import built_example

REPO_ROOT = Path(__file__).resolve().parents[1]
_PURPOSES = ["git outside any repository", "Reports for you", "---", "", "a/b c_d", "café ☃", "UPPER-case"]
# The lock a run holds on its folder.
ONLY_IN_THE_REBUILD = "saw-run-*/run.lock"
# The record of a run, which the rebuild lets only its owner read.
OWN_RECORD = "saw-run-*/run.json"
_MAIN = """
import sys
from stayawake.utils import scratch
keep = sys.argv[1] == "keep"
scratch.new_dir("git outside any repository")
made = scratch.new_file("a key", suffix=".pem")
if keep:
    scratch.kept_dir("Reports for you")
print("made", flush=True)
sys.stdin.readline()
print(scratch.release_path(made))
print(len(scratch.release()))
"""


def _tree(base: Path) -> list:
    entries = []
    for path in sorted(base.rglob("*")):
        rel = str(path.relative_to(base))
        rel = re.sub(r"saw-run-[a-z0-9_]{8}", "saw-run-*", rel)
        rel = re.sub(r"\d{4}-\d{2}-\d{2}-\d{6}-[a-z0-9_]{8}", "STAMP-*", rel)
        rel = re.sub(r"tmp[a-z0-9_]{8}", "tmp*", rel)
        if rel == ONLY_IN_THE_REBUILD:
            continue
        found = os.lstat(path)
        kind = "folder" if stat.S_ISDIR(found.st_mode) else "file"
        mode = stat.S_IMODE(found.st_mode)
        entries.append((rel, kind, mode & 0o700 if rel == OWN_RECORD else mode))
    return sorted(entries)


def _recorded(base: Path) -> dict:
    """Return the account a run records, and whether it records its own process."""
    records = list(base.glob("saw-run-*/run.json"))
    if not records:
        return {}
    record = json.loads(records[0].read_text())
    return {"uid": record["uid"], "names a process": isinstance(record["pid"], int)}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class ScratchMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "scratch_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="scratch-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def run_side(self, argv: list[str], temp: Path) -> tuple:
        env = {**os.environ, "TMPDIR": str(temp), "XDG_STATE_HOME": str(temp / "state"), "PYTHONPATH": str(REPO_ROOT / "src")}
        temp.mkdir()
        side = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        self.assertEqual(side.stdout.readline().strip(), "made")
        made, record = _tree(temp), _recorded(temp)
        released, _ = side.communicate("\n", timeout=60)
        return made, record, released.split(), _tree(temp)

    def test_a_run_is_kept_and_released_as_on_main(self):
        for keep in ("keep", "nokeep"):
            with self.subTest(keep=keep):
                main = self.run_side([sys.executable, "-c", _MAIN, keep], self.work / f"main-{keep}")
                rust = self.run_side([str(self.tool), str(self.work / f"rust-{keep}"), keep], self.work / f"rust-{keep}")
                self.assertEqual(rust[0], main[0])
                self.assertEqual(rust[1], main[1])
                self.assertEqual(rust[2], main[2])
                self.assertEqual(main[2], ["0"])
                self.assertEqual(rust[3], main[3])
                self.assertEqual(any(entry[0].startswith("state/saw/reports/") for entry in main[3]), keep == "keep")

    def test_purposes_name_the_same_folders(self):
        from stayawake.utils import scratch
        printed = subprocess.run([str(self.tool), "slugs", *_PURPOSES], capture_output=True, text=True, check=True).stdout
        self.assertEqual(printed.split("\n")[:-1], [scratch._slug(p) for p in _PURPOSES])


if __name__ == "__main__":
    unittest.main()
