"""saw-detect orders versions exactly as main's comparators do: the same key or refusal for every
version under each rule, the same order for every pair, and the same answer to whether a version falls
in an advisory's ranges and which fixed version to move to."""
import hashlib
import io
import json
import random
import shutil
import sys
import unittest
from unittest import mock

from stayawake.bots.security.dependencies import comparators
from stayawake.bots.security.dependencies.osv import OsvRange
from tests.support.older_pythons import worded_as_this_python_words_it
from tests.support.rust_probe import ProbeCase

RULES = {"semver": comparators.semver_key, "pep440": comparators.pep440_key, "rubygems": comparators.gem_key,
         "maven": comparators.maven_key}
ECOSYSTEMS = ("npm", "cargo", "golang", "composer", "nuget", "pypi", "gem", "maven", "PyPI", "crates.io", "Go",
              "Packagist", "NuGet", "RubyGems", "Maven", "npm:extra", "unknown")
FUZZ_SEED = 20261209
SAMPLED_CODE_POINTS = 6000
MAVEN_POOL = ["1", "1.0", "1-ga", "1.ga", "1-final", "1.0.0", "1-sp", "1-rc1", "1.0-alpha", "1-1", "1.1", "1-a", "1.a",
              "1-snapshot", "1.0.1", "1-xyz", "1-0", "1.0.0.0", "1-release", "1.0-cr", "1-m1", "1-b", "2", "0.9", "1-abc"]
TEMPLATES = {
    "semver": ["{}1.0.0", "1.0.0{}", "1.{}.0", "1.0.0-{}", "1.0.0-a.{}", "{}", "1{}0.0", "1.0.0-{}1"],
    "pep440": ["{}1.0", "1.0{}", "1.{}", "1.0{}1", "1.0.post{}", "1.0r{}", "1.0d{}v", "1.0pr{}", "1.0prev{}ew", "1.0+{}",
               "1!{}", "1.0a{}"],
    "rubygems": ["{}1.0", "1.0{}", "1.{}.0", "1.0.{}", "{}"],
    "maven": ["{}1.0", "1.0{}", "1.{}.0", "1.0-{}", "1.0-a{}", "{}"],
}

# Before 3.13, list.sort took fewer runs as descending and sorted short runs by another binary
# insertion (GH-116554, GH-116939). Maven's order is not transitive, so these range questions,
# whose events main sorts by it, are answered differently there: each one's fingerprint with the
# answer before 3.13 and the answer from 3.13 on, which the Rust gives.
SORTED_DIFFERENTLY_BEFORE_PYTHON_3_13 = {
    "a81bb504719a5b3c": ({"answer": None}, {"answer": "1.0-alpha"}),
    "7476aac4d126584b": ({"answer": False}, {"answer": True}),
    "2db27f49af210b22": ({"answer": False}, {"answer": True}),
}


def fingerprint(case) -> str:
    return hashlib.sha256(json.dumps(case).encode()).hexdigest()[:16]


def wire(text):
    """Write text as the probe reads it: a string, or its code points when it holds a lone surrogate.
    Takes the text. Returns the JSON value."""
    if isinstance(text, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return {"points": [ord(ch) for ch in text]}
    return text


def raised(error: Exception) -> dict:
    return {"error": [type(error).__name__, str(error)]}


def main_order(rule: str, versions: list, pairs: list) -> dict:
    """Read versions under one of main's rules and order pairs of them. Takes the rule, the versions and
    the pairs of positions. Returns the answer in the probe's form."""
    keys, statuses = [], []
    for version in versions:
        try:
            key = RULES[rule](version)
        except Exception as error:  # noqa: BLE001 - the exception is the answer
            keys.append(None)
            statuses.append(raised(error))
            continue
        keys.append(key)
        statuses.append(None if key is None else "key")
    compared = [None if keys[left] is None or keys[right] is None else (keys[left] > keys[right]) - (keys[left] < keys[right])
                for left, right in pairs]
    return {"keys": statuses, "compared": compared}


def main_ranges(op: str, version, ranges: list, ecosystem: str) -> dict:
    """Ask main whether a version falls in ranges, or which fix to take. Takes the operation, the
    version, the ranges as (type, events), each event a sequence of any values as main's database
    holds it, and the ecosystem. Returns the answer in the probe's form."""
    osv_ranges = [OsvRange(kind, tuple(tuple(event) for event in events)) for kind, events in ranges]
    try:
        if op == "in_range":
            answer = comparators.is_version_in_range(version, osv_ranges[0], ecosystem) if osv_ranges else False
        elif op == "any_range":
            answer = comparators.version_in_any_range(version, osv_ranges, ecosystem)
        else:
            answer = wire(comparators.fixed_version_for(version, osv_ranges, ecosystem))
    except Exception as error:  # noqa: BLE001 - the exception is the answer
        return raised(error)
    return {"answer": answer}


def ranges_request(op: str, version, ranges: list, ecosystem: str) -> dict:
    return {"kind": "versions", "op": op, "version": wire(version), "ecosystem": wire(ecosystem),
            "ranges": [{"type": wire(kind), "events_json": json.dumps([list(event) for event in events])} for kind, events in ranges]}


def interesting_code_points() -> list[int]:
    """List the code points a version rule can treat apart from any other symbol: digits, spaces,
    letters that change case or match a letter under IGNORECASE, ASCII, surrogates, and a fixed
    random sample of the rest. Returns them."""
    chooser = random.Random(FUZZ_SEED)
    chosen = []
    for point in range(0x110000):
        ch = chr(point)
        if (point < 0x80 or 0xD800 <= point <= 0xDFFF or ch.isdigit() or ch.isdecimal() or ch.isspace() or ch.isnumeric()
                or ch.lower() != ch or ch.upper() != ch or ch.casefold() != ch):
            chosen.append(point)
    chosen += chooser.sample(range(0x110000), SAMPLED_CODE_POINTS)
    return sorted(set(chosen))


def harvested_comparator_calls() -> list[tuple]:
    """Run main's comparator tests, recording each call they make to a comparator. Returns the calls as
    (function name, arguments)."""
    from tests.bots.security import test_comparators

    calls = []

    def recording(name, function):
        def record(*args):
            calls.append((name, args))
            return function(*args)
        return record

    names = ("semver_key", "pep440_key", "gem_key", "maven_key", "is_version_in_range", "version_in_any_range",
             "fixed_version_for")
    with mock.patch.multiple(test_comparators, **{name: recording(name, getattr(comparators, name)) for name in names}):
        suite = unittest.defaultTestLoader.loadTestsFromModule(test_comparators)
        outcome = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    if not outcome.wasSuccessful():
        raise AssertionError("main's comparator tests fail on their own")
    return calls


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class VersionsOrderAsMainOrdersThem(ProbeCase):

    def assert_order_same(self, rule: str, versions: list, pairs: list):
        answer = self.probe([{"kind": "versions", "op": "order", "rule": rule, "versions": [wire(v) for v in versions],
                              "pairs": pairs}])[0]
        expected = main_order(rule, versions, pairs)
        differing = [(versions[at], mine, main) for at, (mine, main) in enumerate(zip(answer["keys"], expected["keys"]))
                     if mine != main]
        self.assertEqual(differing[:5], [], f"{rule}: {len(differing)} of {len(versions)} versions read differently")
        differing = [(versions[left], versions[right], mine, main)
                     for (left, right), mine, main in zip(pairs, answer["compared"], expected["compared"]) if mine != main]
        self.assertEqual(differing[:5], [], f"{rule}: {len(differing)} of {len(pairs)} pairs ordered differently")

    def assert_ranges_same(self, cases: list) -> set:
        """Ask the probe and main the same range questions. Takes the questions. Returns the
        fingerprints of those this Python is known to answer differently from 3.13 and later."""
        answers = [{"error": worded_as_this_python_words_it(answer["error"])} if "error" in answer else answer
                   for answer in self.probe([ranges_request(*case) for case in cases])]
        expected, sorted_differently = [], set()
        for case in cases:
            main = main_ranges(*case)
            known = SORTED_DIFFERENTLY_BEFORE_PYTHON_3_13.get(fingerprint(case)) if sys.version_info < (3, 13) else None
            if known:
                self.assertEqual(main, known[0], case)
                sorted_differently.add(fingerprint(case))
                main = known[1]
            expected.append(main)
        differing = [(case, mine, main) for case, mine, main in zip(cases, answers, expected) if mine != main]
        self.assertEqual(differing[:5], [], f"{len(differing)} of {len(cases)} range questions answered differently")
        return sorted_differently

    def test_every_case_of_mains_comparator_tests_answers_as_main(self):
        calls = harvested_comparator_calls()
        rule_of = {"semver_key": "semver", "pep440_key": "pep440", "gem_key": "rubygems", "maven_key": "maven"}
        for function, rule in rule_of.items():
            versions = sorted({args[0] for name, args in calls if name == function})
            self.assertTrue(versions, function)
            self.assert_order_same(rule, versions, [[left, right] for left in range(len(versions)) for right in range(len(versions))])
        op_of = {"is_version_in_range": "in_range", "version_in_any_range": "any_range", "fixed_version_for": "fixed"}
        cases = []
        for name, args in calls:
            if name in op_of:
                version, ranges, ecosystem = args
                ranges = [ranges] if isinstance(ranges, OsvRange) else list(ranges)
                cases.append((op_of[name], version, [(r.type, list(r.events)) for r in ranges], ecosystem))
        self.assertGreater(len(cases), 40)
        self.assert_ranges_same(cases)

    def test_each_character_in_each_place_reads_and_orders_as_main(self):
        points = interesting_code_points()
        for rule, templates in TEMPLATES.items():
            versions = ["1.0"] + [template.format(chr(point)) for template in templates for point in points]
            self.assert_order_same(rule, versions, [[at, 0] for at in range(len(versions))])

    def test_errors_main_raises_are_raised_with_its_words(self):
        long_digits = "1" * 4301
        self.assert_order_same("semver", ["1.0.0-" + chr(0xB2), "1.0.0-" + long_digits, long_digits + ".0", "1.0.0-4300" + "0" * 4297,
                                          "1.0.0-" + chr(0x661) + chr(0x662), "1.0.0-" + chr(0xD800), chr(0xD800) + "1.0"], [])
        self.assert_order_same("pep440", ["1.0prev" + chr(0x131) + "ew", "1.0PREV" + chr(0x131) + "EW1", long_digits, "1." + long_digits,
                                          "1!" + long_digits, "1.0a" + long_digits, "1.0.post" + long_digits, "1.0.dev" + long_digits,
                                          "1.0" + chr(0xD800)], [])
        self.assert_order_same("rubygems", [long_digits, "1." + long_digits + "a", chr(0xD800) + "1"], [])
        self.assert_order_same("maven", [long_digits, "1-" + long_digits, "1-" + chr(0xD800)], [])
        cases = [(op, version, [("ECOSYSTEM", [("introduced", "0"), ("fixed", bound)])], ecosystem)
                 for op in ("in_range", "fixed") for version, bound, ecosystem in (
                     ("1.0prev" + chr(0x131) + "ew", "2.0", "pypi"), ("1.0", "1.0prev" + chr(0x131) + "ew", "pypi"),
                     ("1.0.0-" + chr(0xB2), "2.0.0", "npm"), ("1.0.0", "2.0.0-" + chr(0xB2), "npm"),
                     ("1." + long_digits, "2", "gem"), ("1", "1-" + long_digits, "maven"))]
        self.assert_ranges_same(cases)

    def test_maven_orders_events_as_mains_sort_does_where_its_order_is_not_transitive(self):
        chooser = random.Random(FUZZ_SEED)
        cases = []
        for _ in range(400):
            events = [(chooser.choice(("introduced", "fixed", "last_affected", "introduced")), chooser.choice(MAVEN_POOL))
                      for _ in range(chooser.choice((2, 5, 20, 63, 64, 65, 100, 200)))]
            ranges = [("ECOSYSTEM", events)]
            for version in chooser.sample(MAVEN_POOL, 4):
                cases += [("in_range", version, ranges, "maven"), ("fixed", version, ranges + [("ECOSYSTEM", events[::-1])], "maven")]
        sorted_differently = self.assert_ranges_same(cases)
        self.assertEqual(sorted_differently, set(SORTED_DIFFERENTLY_BEFORE_PYTHON_3_13) if sys.version_info < (3, 13) else set())

    def test_random_ranges_answer_as_main_in_every_ecosystem(self):
        chooser = random.Random(FUZZ_SEED)
        pool = ["0", "1", "1.0", "1.0.0", "1.2", "1.2.3", "2.0.0-rc.1", "2.0.0", "1.0a1", "1.0.post1", "1.0.dev1", "v1.2.3",
                "1.0.0.beta", "1-ga", "1-sp", "x", "1.x", "", " 1.0 ", "1!1.0", "1.0+build", "3", "10.0.0", "1.0-SNAPSHOT"]
        cases = []
        for _ in range(3000):
            ranges = [(chooser.choice(("SEMVER", "ECOSYSTEM", "ECOSYSTEM", "GIT")),
                       [(chooser.choice(("introduced", "fixed", "last_affected", "limit")), chooser.choice(pool))
                        for _ in range(chooser.randint(0, 6))]) for _ in range(chooser.randint(0, 3))]
            cases.append((chooser.choice(("in_range", "any_range", "fixed")), chooser.choice(pool), ranges, chooser.choice(ECOSYSTEMS)))
        self.assert_ranges_same(cases)

    def test_fixes_under_two_rules_or_with_equal_keys_are_chosen_as_main_chooses_them(self):
        fixes = ["1.0", "1.0.0", "1.0.0.0", "v1.0.0", "2.0", "2.0.0", "1.5", "10.0", "1.0-ga", "1.0.0-rc.1",
                 "1.4" + chr(0xD800), "1.0" + chr(0xDFFF)]
        cases = []
        for ecosystem in ECOSYSTEMS:
            for first in fixes:
                for second in fixes:
                    for kinds in (("SEMVER", "ECOSYSTEM"), ("ECOSYSTEM", "SEMVER"), ("ECOSYSTEM", "ECOSYSTEM")):
                        cases.append(("fixed", "0.5", [(kinds[0], [("introduced", "0"), ("fixed", first)]),
                                                       (kinds[1], [("introduced", "0"), ("fixed", second)])], ecosystem))
        self.assert_ranges_same(cases)

    def test_stored_events_of_any_shape_and_odd_names_answer_as_main(self):
        chooser = random.Random(FUZZ_SEED)
        values = ["introduced", "fixed", "last_affected", "0", "1.0.0", "2.0.0", "1.5", "v1.2.3", "1.0a1", "", 0, 1, 1.0, True,
                  None, [], ["1.0.0"], {}, {"fixed": "1.0.0"}, "1.0" + chr(0xD800), 10 ** 30]
        bounds = ["0", "0", "1.0.0", "1.1", "2.0.0", "1.5", "3", "1.0.0" + chr(0xD800)]
        kinds = ["SEMVER", "ECOSYSTEM", "ECOSYSTEM", "SEMVER", "GIT", "semver", "SEMVER" + chr(0xDC00), ""]
        ecosystems = list(ECOSYSTEMS) + ["PyPI" + chr(0xD800), "Py" + chr(0xD800) + ":x", chr(0x130) + "pypi", "CRATES.IO:x", ""]
        cases = []
        for _ in range(3000):
            ranges = []
            for _ in range(chooser.randint(0, 3)):
                events = []
                for _ in range(chooser.randint(0, 5)):
                    if chooser.random() < 0.85:
                        bound = chooser.choice(bounds) if chooser.random() < 0.8 else chooser.choice(values)
                        events.append([chooser.choice(("introduced", "fixed", "last_affected", "introduced")), bound])
                    else:
                        events.append([chooser.choice(values) for _ in range(chooser.choice((0, 1, 3)))])
                ranges.append((chooser.choice(kinds), events))
            cases.append((chooser.choice(("in_range", "any_range", "fixed")), chooser.choice(["1.2.0", "1.0.0", "x", "2.5"]),
                          ranges, chooser.choice(ecosystems)))
        self.assert_ranges_same(cases)

    def test_random_versions_order_as_main_under_each_rule(self):
        chooser = random.Random(FUZZ_SEED)
        alphabet = list("0123456789.-+_!vVabcdeprostlimfngxyzAB ") + ["rc", "dev", "post", "alpha", "beta", "pre", "ga", "sp", "final",
                                                                     "snapshot", "milestone", chr(0x661), chr(0x131), chr(0x130)]
        versions = ["".join(chooser.choice(alphabet) for _ in range(chooser.randint(0, 10))) for _ in range(400)]
        pairs = [[chooser.randrange(len(versions)), chooser.randrange(len(versions))] for _ in range(20000)]
        for rule in RULES:
            self.assert_order_same(rule, versions, pairs)


if __name__ == "__main__":
    unittest.main()
