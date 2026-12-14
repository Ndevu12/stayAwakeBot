"""saw-utils reads Windows paths by the rules `ntpath` and `PureWindowsPath` follow in CPython 3.14: drives,
shares and long-path prefixes, either slash, `.` and `..` parts, case ignored where Python ignores it, and lone
surrogates kept. The comparison runs on 3.14 and later."""
import ntpath
import random
import shutil
import sys
import unittest
from pathlib import PureWindowsPath

from tests.support.rust_probe import ProbeCase

_PREFIXES = ("", "C:", "c:", "C:\\", "c:/", "\\", "/", "\\\\", "//", "\\\\server\\share", "//server/share\\",
             "\\\\server", "\\\\?\\C:\\", "\\\\?\\UNC\\srv\\shr", "\\\\?\\unc\\srv", "\\\\.\\device\\", "\\\\?\\",
             "\\\\.\\", "D:", "\\\\a\\b\\c", "\\\\?\\Volume{x}\\", "/\\host/share", "::")
_PARTS = ("a", "B", "..", ".", "", "x.txt", ".hidden", "y.", "..z", "\u540d", "\u03a3\u0391\u03a3", "\u0130", "\udcff",
          "c:", "con", "a b", "\u00df", "Node_Modules")
_SEPARATORS = ("\\", "/", "\\\\", "/\\")


def _paths(count: int) -> list[str]:
    """Build paths from every prefix and a seeded choice of parts and separators. Takes how many to build.
    Returns them."""
    chosen = random.Random(14)
    paths = list(_PREFIXES)
    while len(paths) < count:
        parts = [chosen.choice(_PARTS) for _ in range(chosen.randrange(0, 5))]
        joined = "".join(part + chosen.choice(_SEPARATORS) for part in parts)
        paths.append(chosen.choice(_PREFIXES) + (joined[:-1] if chosen.random() < 0.7 else joined))
    return paths


def _bases(path: str, chosen: random.Random) -> list[str]:
    """Build bases for a path: its folders above, in either case and either slash, and another path's
    prefix. Takes the path and the seeded choice. Returns them."""
    pure = PureWindowsPath(path)
    above = [str(parent) for parent in pure.parents] + [str(pure)]
    return [chosen.choice((text, text.swapcase(), text.replace("\\", "/"))) for text in above]


def _points(text: str) -> list[int]:
    return [ord(ch) for ch in text]


def _text(points) -> str:
    return "".join(map(chr, points))


def _pure(path: str) -> dict:
    pure = PureWindowsPath(path)
    named = list(pure.parts[1:]) if pure.drive or pure.root else list(pure.parts)
    return {"parts": named, "text": str(pure), "posix_text": pure.as_posix(), "parent": str(pure.parent)}


def _or_none(answer):
    """Run a Python answer. Takes it. Returns what it gives, or None where Python raises ValueError."""
    try:
        return answer()
    except ValueError:
        return None


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
@unittest.skipUnless(sys.version_info >= (3, 14), "the Rust follows CPython 3.14's Windows path rules")
class WindowsPathsReadAsPythonReadsThem(ProbeCase):
    package = "saw-utils"
    example = "windows_paths_probe"

    def _compare(self, requests: list[tuple], python: list, read=lambda answer: answer) -> None:
        """Check the Rust answers each request as Python does. Takes the requests, Python's answers and how to
        read a Rust answer. Returns nothing."""
        rust = self.probe([[operation, *map(_points, paths)] for operation, *paths in requests])
        differ = [(request, read(got), wanted) for request, got, wanted in zip(requests, rust, python) if read(got) != wanted]
        self.assertEqual(differ[:10], [])

    def test_one_path_reads_as_ntpath_reads_it(self):
        paths = _paths(1500)
        for operation, python, read in (
                ("split_root", ntpath.splitroot, lambda got: tuple(map(_text, got))),
                ("is_absolute", ntpath.isabs, bool),
                ("normalised", ntpath.normpath, _text),
                ("has_extension", lambda path: bool(ntpath.splitext(path)[1]), bool),
                ("folder_part", ntpath.dirname, _text),
                ("lowered", str.lower, _text)):
            with self.subTest(operation):
                self._compare([(operation, path) for path in paths], [python(path) for path in paths], read)

    def test_two_paths_join_and_share_as_ntpath_has_them(self):
        chosen = random.Random(15)
        paths = _paths(400)
        pairs = [(chosen.choice(paths), chosen.choice(paths)) for _ in range(1500)]
        pairs += [(path, base) for path in paths[:300] for base in _bases(path, chosen)[:2]]
        self._compare([("join", one, other) for one, other in pairs], [ntpath.join(one, other) for one, other in pairs], _text)
        self._compare([("common_path", one, other) for one, other in pairs],
                      [_or_none(lambda: ntpath.commonpath([one, other])) for one, other in pairs],
                      lambda got: None if got is None else _text(got))

    def test_a_pure_path_reads_and_relates_as_pure_windows_path_does(self):
        chosen = random.Random(16)
        paths = _paths(1200)
        self._compare([("pure", path) for path in paths], [_pure(path) for path in paths],
                      lambda got: {key: [_text(part) for part in value] if key == "parts" else _text(value)
                                   for key, value in got.items()})
        pairs = [(path, base) for path in paths for base in _bases(path, chosen)]
        pairs += [(chosen.choice(paths), chosen.choice(paths)) for _ in range(1000)]
        python = [_or_none(lambda: str(PureWindowsPath(one).relative_to(PureWindowsPath(other)))) for one, other in pairs]
        self.assertGreater(sum(answer is not None for answer in python), 1000)
        self._compare([("relative_to", one, other) for one, other in pairs], python,
                      lambda got: None if got is None else _text(got))


if __name__ == "__main__":
    unittest.main()
