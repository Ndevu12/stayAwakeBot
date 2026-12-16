"""saw-platform never removes through a bind mount on the same device met inside a staging kit, even
when the list of mount points was read before the mount was made or `statx` names no mount, and
refuses the removal when no reader names one. Main removes through it."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.rust_probe import built_example

INSIDE = r"""
import json, os, subprocess, sys
from pathlib import Path
from stayawake.utils import folders_posix

probe, work = sys.argv[1], Path(sys.argv[2])
answers = {}
readers = {"rust": [True, True], "rust-fdinfo-only": [False, True], "rust-no-reader": [False, False]}
for side in ("main", *readers):
    root = work / side
    (root / "parent" / "kit" / "inner" / "mounted").mkdir(parents=True)
    (root / "parent" / "kit" / "loose").write_text("x")
    (root / "victim").mkdir()
    (root / "victim" / "kept").write_text("kept")
    subprocess.run(["mount", "--bind", str(root / "victim"), str(root / "parent" / "kit" / "inner" / "mounted")], check=True)
    parent = root / "parent"
    if side == "main":
        with folders_posix.hold(parent) as held:
            removed = held.remove_on_one_device("kit", held.device(), frozenset(), str(parent))
    else:
        op = ["remove_on_one_device", "kit", None, [], str(parent), readers[side]]
        request = {"action": "held", "path": str(parent), "ops": [op]}
        removed = json.loads(subprocess.run([probe], input=json.dumps(request), capture_output=True, text=True,
                                            check=True).stdout)[0]
    subprocess.run(["umount", str(root / "parent" / "kit" / "inner" / "mounted")], check=False)
    answers[side] = [removed, (root / "victim" / "kept").exists(), (parent / "kit" / "loose").exists()]
print(json.dumps(answers))
"""


def _namespaces_allowed() -> bool:
    if not shutil.which("unshare") or not shutil.which("mount"):
        return False
    return subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(shutil.which("cargo") and sys.platform == "linux" and _namespaces_allowed(),
                     "needs cargo and unprivileged mount namespaces on Linux")
class ABindMountInsideAKitIsNeverRemovedThrough(unittest.TestCase):

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="held-folders-mounts-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def test_the_mounted_folder_stays_whole_where_main_empties_it(self):
        probe = built_example("saw-platform", "held_folders_probe")
        done = subprocess.run(["unshare", "-rm", sys.executable, "-c", INSIDE, str(probe), str(self.work)],
                              capture_output=True, text=True, check=True)
        answers = json.loads(done.stdout)
        self.assertEqual(answers["rust"], [False, True, False])
        self.assertEqual(answers["main"], [False, False, False])

    def test_the_mount_is_still_named_from_fdinfo_and_nothing_goes_when_neither_names_it(self):
        probe = built_example("saw-platform", "held_folders_probe")
        done = subprocess.run(["unshare", "-rm", sys.executable, "-c", INSIDE, str(probe), str(self.work)],
                              capture_output=True, text=True, check=True)
        answers = json.loads(done.stdout)
        self.assertEqual(answers["rust-fdinfo-only"], [False, True, False])
        self.assertEqual(answers["rust-no-reader"], [False, True, True])


if __name__ == "__main__":
    unittest.main()
