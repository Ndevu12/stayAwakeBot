"""saw-utils answers Python's character rules exactly like the running Python, on every code point.
The data file comes from one Python, and another Python differs from it at code points one Unicode
version assigns and the other does not, and at the code points named below whose rule a Unicode
version between the two changed."""
import json
import os
import shutil
import subprocess
import unicodedata
import unittest

import _sre

from tests.support.characters import DATA_FILE, EXTRA_CASES, RULES, read_data, render, rule_ranges

from tests.support.rust_probe import REPO_ROOT, TARGET_DIR

_SURROGATES = set(range(0xD800, 0xE000))
_CASE_GAINED_IN = {(16, 0): {0x019B, 0x0264}, (17, 0): {0xA7D3, 0xA7D5}}
_NAME_CONTINUING_GAINED_IN = {(15, 1): {0x200C, 0x200D, 0x30FB, 0xFF65}}
_CASE_IGNORABLE_LOST_IN = {(16, 0): {0x1171E}}
_CHANGED_IN = {"identifier_continue": _NAME_CONTINUING_GAINED_IN, "cased": _CASE_GAINED_IN, "upper": _CASE_GAINED_IN,
               "capitalized": _CASE_GAINED_IN,
               "case_ignorable": _CASE_IGNORABLE_LOST_IN}


def _unicode(version: str) -> tuple[int, int]:
    return tuple(int(part) for part in version.split(".")[:2])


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
    answers["lower"] = {code: _sre.unicode_tolower(code) for code in range(0x110000) if _sre.unicode_tolower(code) != code}
    answers["casefold"] = {code: tuple(map(ord, chr(code).casefold())) for code in range(0x110000)
                           if chr(code).casefold() != chr(code)}
    answers["lowered_text"] = {code: tuple(map(ord, chr(code).lower())) for code in range(0x110000)
                               if code not in _SURROGATES and chr(code).lower() != chr(code)}
    answers["upper"] = {code: tuple(map(ord, chr(code).upper())) for code in range(0x110000)
                        if code not in _SURROGATES and chr(code).upper() != chr(code)}
    answers["capitalized"] = {code: tuple(map(ord, chr(code).capitalize())) for code in range(0x110000)
                              if code not in _SURROGATES and chr(code).capitalize() != chr(code)}
    return answers


def _mapping_residual(rust_pairs, python: dict) -> set:
    rust = {code: tuple(into) for code, into in rust_pairs}
    return {code for code in set(rust) | set(python) if rust.get(code) != python.get(code)}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class CharactersMatchPython(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-utils", "--example", "characters_probe"],
                       cwd=REPO_ROOT, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR)))
        probe = TARGET_DIR / "debug" / "examples" / "characters_probe"
        cls.rust = json.loads(subprocess.run([str(probe)], capture_output=True, text=True, check=True).stdout)
        cls.python = _python_answers()
        cls.data = read_data(DATA_FILE.read_text(encoding="utf-8"))
        assigned_here = _codes(rule_ranges(RULES["assigned"]))
        cls.assigned_in_one_version = assigned_here ^ cls.data["assigned"]
        cls.same_unicode = cls.data["unicode"] == unicodedata.unidata_version

    def _assert_differs_only_where_unicode_versions_do(self, name: str, residual: set) -> None:
        changed = self._changed_between_versions(_CHANGED_IN.get(name, {}))
        self.assertEqual(sorted(residual & changed), sorted(changed), name)
        if self.same_unicode:
            self.assertEqual(sorted(residual), [], name)
        else:
            self.assertEqual(sorted(residual - changed - self.assigned_in_one_version), [], name)

    def _changed_between_versions(self, changed_in: dict) -> set:
        low, high = sorted((_unicode(self.data["unicode"]), _unicode(unicodedata.unidata_version)))
        return set().union(*(codes for version, codes in changed_in.items() if low < version <= high))

    def test_each_rule_holds_where_python_says_it_does(self):
        for name in ("space", "alnum", "alpha", "word", "printable", "line_boundary", "isdecimal", "digit", "identifier_start",
                     "identifier_continue", "case_ignorable", "final_sigma_cased", "control_or_line_separator",
                     "name_mark"):
            with self.subTest(rule=name):
                self._assert_differs_only_where_unicode_versions_do(name, _codes(self.rust[name]) ^ self.python[name])

    def test_each_character_folds_as_python_folds_it(self):
        residual = _mapping_residual(self.rust["casefold"], self.python["casefold"])
        self._assert_differs_only_where_unicode_versions_do("casefold", residual)

    def test_each_character_lowers_as_str_lower_lowers_it(self):
        residual = _mapping_residual(self.rust["lowered_text"], self.python["lowered_text"])
        self._assert_differs_only_where_unicode_versions_do("lowered_text", residual)

    def test_each_character_is_written_in_capitals_as_python_writes_it(self):
        residual = _mapping_residual(self.rust["upper"], self.python["upper"])
        self._assert_differs_only_where_unicode_versions_do("upper", residual)

    def test_each_character_is_capitalised_as_str_capitalize_capitalises_it(self):
        residual = _mapping_residual(self.rust["capitalized"], self.python["capitalized"])
        self._assert_differs_only_where_unicode_versions_do("capitalized", residual)

    def test_each_decimal_digit_has_the_value_python_gives_it(self):
        rust, python = _values(self.rust["decimal"]), self.python["decimal"]
        residual = {code for code in set(rust) | set(python) if rust.get(code) != python.get(code)}
        self._assert_differs_only_where_unicode_versions_do("decimal", residual)

    def test_sre_lowers_and_cases_each_character_as_python_does(self):
        rust_lower, python_lower = {code: lowered for code, lowered in self.rust["lower"]}, self.python["lower"]
        residual = {code for code in set(rust_lower) | set(python_lower) if rust_lower.get(code) != python_lower.get(code)}
        self._assert_differs_only_where_unicode_versions_do("lower", residual)
        self._assert_differs_only_where_unicode_versions_do("cased", _codes(self.rust["cased"]) ^ self.python["cased"])

    def test_sre_counts_the_same_further_cases_as_python(self):
        self.assertEqual({code: tuple(others) for code, others in self.rust["fold"]}, dict(EXTRA_CASES))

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
