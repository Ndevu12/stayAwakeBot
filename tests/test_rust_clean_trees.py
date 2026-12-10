"""saw-engine reads, marks and writes saw's records of trees checked clean the same way main does: byte
for byte the same record written with the same mode, the same answer to whether a tree was scanned
clean, and a record main cannot read never loaded."""
import json
import os
import shutil
import unittest

from stayawake.bots.security import records
from tests.support.clean_trees_sandbox import CleanTreesSandbox

UNREADABLE = {"malformed": ("{not json", "NotJson"), "not an object": ("[1, 2]", "NotAnObject"),
              "not text": (b'{"\xff": "x"}', "NotText")}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class TheRecordsOfTreesCheckedCleanMatchMain(CleanTreesSandbox):

    def _real(self, name: str) -> str:
        return os.path.realpath(self.repos[name])

    def _marks(self, which: str) -> dict:
        one, two, three = self._real("one"), self._real("two"), self._real("three")
        marks = [[one, "clean"], [three, "not verified"], [two, "clean"], [one, "clean"]]
        if which == "scan-cache":
            marks += [[two, "not clean"], [three, "not clean"]]
        return {"which": which, "marks": marks, "asks": [one, two, three, self.gone]}

    def _held(self) -> str:
        one, two = self._real("one"), self._real("two")
        return ('{"%s": "old", "%s": [5, {"a": null, "n": NaN, "m": -Infinity}], "%s": 1e400, '
                '"\\udcff/x": "z", "\\ud800": "w", "relative": "r", "%s": "first", "%s": "second", '
                '"%s": 123456789012345678901234567890}') % (self.gone, one, self._real("three"), two, two, self.key)

    def test_each_record_is_read_marked_and_written_as_main_does(self):
        for which in ("scan-cache", "settings-scans"):
            seeds = {"no record": None, "entries": self._held(), "empty": "{}",
                     **{name: seed for name, (seed, _why) in UNREADABLE.items()}}
            for name, seed in seeds.items():
                with self.subTest(which=which, seed=name):
                    why = UNREADABLE.get(name, (None, None))[1]
                    found = self._compare(f"{which}-{name}", self._marks(which), seed,
                                          louder=["unreadable", why] if why else None)
                    self.assertIs(found["saved"], True)
                    self.assertEqual(found["marked"][:3], [True, False, True])
                    self.assertEqual(found["holds"][1:], [which == "settings-scans", False, False])

    def test_a_tree_scanned_clean_is_known_from_either_record(self):
        one = self._real("one")
        for which in ("scan-cache", "settings-scans"):
            with self.subTest(which=which):
                found = self._compare(f"either-{which}", {"which": which, "marks": [[one, "clean"]], "asks": [one]})
                self.assertEqual(found["holds"], [True])
                self.assertIn(json.dumps(self.key), found["written"])

    def test_a_link_at_the_record_s_name_is_written_through_for_the_scan_cache_alone(self):
        one = self._real("one")
        through = self._compare("link-scan-cache", {"which": "scan-cache", "marks": [[one, "clean"]], "asks": [one]},
                                "{}", link=True)
        self.assertEqual((through["saved"], through["holds"]), (True, [True]))
        refused = self._compare("link-settings", {"which": "settings-scans", "marks": [[one, "clean"]], "asks": [one]},
                                "{}", link=True)
        self.assertEqual((refused["saved"], refused["holds"]), (["not written"], [False]))

    def test_a_record_folder_inside_a_repository_keeps_nothing(self):
        self.new_repo("main/inside")
        self.new_repo("rust/inside")
        one = self._real("one")
        for which in ("scan-cache", "settings-scans"):
            with self.subTest(which=which):
                found = self._compare("inside", {"which": which, "marks": [[one, "clean"]], "asks": [one]},
                                      cache="cache")
                self.assertEqual((found["problem"], found["saved"], found["holds"]),
                                 (["not kept", records.NOT_KEPT], ["not kept", records.NOT_KEPT], [False]))


if __name__ == "__main__":
    unittest.main()
