"""saw-platform removes a deep tree on one device as main does wherever main's removal reads it, and
finishes the removal past the depth where main's own recursion gives up."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support.rust_probe import ProbeCase

if os.name == "posix":
    from stayawake.utils import folders_posix


def _deep(root: Path, levels: int) -> None:
    """Make `levels` nested folders named `d` under `root/parent`, a file and a closed folder beside
    every hundredth, without ever naming the whole path."""
    (root / "parent").mkdir(parents=True)
    fd = os.open(root / "parent", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for level in range(levels):
            os.mkdir("d", dir_fd=fd)
            if level % 100 == 0:
                os.close(os.open("file", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
                os.mkdir("closed", 0o500, dir_fd=fd)
            inner = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = inner
    finally:
        os.close(fd)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows holds folders apart")
class DeepRemovalMatchesMain(ProbeCase):
    package = "saw-platform"
    example = "held_folders_probe"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="held-folders-deep-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def _remove(self, side: str, levels: int):
        root = self.work / side
        _deep(root, levels)
        parent = root / "parent"
        if side == "main":
            with folders_posix.hold(parent) as held:
                return held.remove_on_one_device("d", held.device(), frozenset(), str(parent)), sorted(os.listdir(parent))
        ops = [["remove_on_one_device", "d", None, [], str(parent)]]
        return self.probe([{"action": "held", "path": str(parent), "ops": ops}])[0][0], sorted(os.listdir(parent))

    def test_a_tree_main_can_walk_is_removed_as_main_removes_it(self):
        main = self._remove("main", 300)
        self.assertEqual(main, (True, ["closed", "file"]))
        self.assertEqual(self._remove("rust", 300), main)

    def test_past_main_s_depth_the_removal_still_finishes(self):
        removed, left = self._remove("main", 3000)
        self.assertFalse(removed)
        self.assertEqual(left, ["closed", "d", "file"])
        self.assertEqual(self._remove("rust", 3000), (True, ["closed", "file"]))


if __name__ == "__main__":
    unittest.main()
