"""saw-utils reads Windows paths by Python's `ntpath` rules on any system: whether a path is absolute,
its drive, root and rest, and its normal form, for drive letters, UNC shares, device prefixes, mixed
separators, parent parts, trailing separators and empty text."""
import itertools
import json
import ntpath
import shutil
import subprocess
import unittest

from tests.support.rust_probe import built_example

PIECES = ["", "C:", "c:", "C:\\", "C:/", "\\", "/", "\\\\", "//", "\\\\server\\share", "//server/share",
          "\\\\?\\", "\\\\?\\C:\\", "\\\\?\\UNC\\server\\share", "\\\\?\\unc\\srv\\shr", "\\\\.\\device",
          "..", ".", "a", "b\\", "c/", "..\\..", "x\\..\\y", "x/./y", "a\\\\b", "é", "\\\\server", "::", "C:a"]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class WindowsPathsMatchNtpath(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-utils", "windows_paths_probe")

    def test_each_path_reads_as_ntpath_reads_it(self):
        paths = sorted({a + b for a, b in itertools.product(PIECES, repeat=2)}
                       | {a + "\\" + b + "/" for a, b in itertools.product(PIECES[:12], PIECES[16:])})
        rust = json.loads(subprocess.run([str(self.tool)], input=json.dumps(paths), capture_output=True, text=True,
                                         check=True).stdout)
        python = [[ntpath.isabs(p), list(ntpath.splitroot(p)), ntpath.normpath(p)] for p in paths]
        for path, mine, theirs in zip(paths, rust, python):
            self.assertEqual(theirs, mine, path)
        self.assertGreater(len(paths), 900)


if __name__ == "__main__":
    unittest.main()
