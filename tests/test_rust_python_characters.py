"""saw-model answers Python's character rules exactly like the running Python, on every code point.
The data file comes from one Python, and another Python differs from it at code points one Unicode
version assigns and the other does not."""
import json
import os
import shutil
import subprocess
import unicodedata
import unittest

from tests.support.python_characters import DATA_FILE, RULES, read_data, render, rule_ranges

from tests.support.detect_probe import REPO_ROOT, TARGET_DIR

_SURROGATES = set(range(0xD800, 0xE000))


def _codes(ranges) -> set[int]:
    return {code for first, last, *_ in ranges for code in range(first, last + 1)}


def _values(ranges) -> dict[int, int]:
    return {code: value + code - first for first, last, value in ranges for code in range(first, last + 1)}


def _python_answers() -> dict:
    answers = {name: _codes(rule_ranges(rule)) - _SURROGATES for name, rule in RULES.items()}
    answers["word"] = answers["alnum"] | {ord("_")}
    answers["decimal"] = {code: unicodedata.decimal(chr(code)) for code in range(0x110000)
                          if unicodedata.decimal(chr(code), None) is not None}
    answers["isdecimal"] = set(answers["decimal"])
    return answers


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class CharactersMatchPython(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-model", "--example", "python_characters_probe"],
                       cwd=REPO_ROOT, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR)))
        probe = TARGET_DIR / "debug" / "examples" / "python_characters_probe"
        cls.rust = json.loads(subprocess.run([str(probe)], capture_output=True, text=True, check=True).stdout)
        cls.python = _python_answers()
        cls.data = read_data(DATA_FILE.read_text(encoding="utf-8"))
        assigned_here = _codes(rule_ranges(RULES["assigned"]))
        cls.assigned_in_one_version = assigned_here ^ cls.data["assigned"]
        cls.same_unicode = cls.data["unicode"] == unicodedata.unidata_version

    def _assert_differs_only_where_assignment_does(self, name: str, residual: set) -> None:
        if self.same_unicode:
            self.assertEqual(sorted(residual), [], name)
        else:
            self.assertEqual(sorted(residual - self.assigned_in_one_version), [], name)

    def test_each_rule_holds_where_python_says_it_does(self):
        for name in ("space", "alnum", "word", "printable", "line_boundary", "isdecimal"):
            with self.subTest(rule=name):
                self._assert_differs_only_where_assignment_does(name, _codes(self.rust[name]) ^ self.python[name])

    def test_each_decimal_digit_has_the_value_python_gives_it(self):
        rust, python = _values(self.rust["decimal"]), self.python["decimal"]
        residual = {code for code in set(rust) | set(python) if rust.get(code) != python.get(code)}
        self._assert_differs_only_where_assignment_does("decimal", residual)

    def test_surrogates_hold_no_rule_in_python(self):
        for name, rule in RULES.items():
            if name != "assigned":
                self.assertFalse(any(rule(chr(code)) for code in _SURROGATES), name)

    def test_the_data_file_is_what_python_writes_for_its_unicode_version(self):
        if not self.same_unicode:
            self.skipTest(f"the data file is written from Unicode {self.data['unicode']}")
        written, kept = render().splitlines(), DATA_FILE.read_text(encoding="utf-8").splitlines()
        self.assertEqual(written[2:], kept[2:])


if __name__ == "__main__":
    unittest.main()
