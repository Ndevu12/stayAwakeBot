"""saw-act moves aside what is where a denial goes, and puts it back, as main's hold_aside does: the
same answers, the same held-aside names and the same home left behind. The administrator's unlock is
compared on main's decision and main's exact commands, never run as root."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

from tests.support.host_denial_acts import HOLD_RECORD, STAMP, HostDenialActsCase, home_tree

PLACE = ".local/share/place"


def a_folder(home: Path, relative=PLACE) -> Path:
    place = home / os.fsdecode(relative)
    (place / "inner").mkdir(parents=True)
    (place / "inner" / "file").write_text("kept")
    (place / "loose").write_text("x")
    return place


def a_file(home: Path) -> None:
    (home / PLACE).parent.mkdir(parents=True)
    (home / PLACE).write_text("a file")


def a_link(home: Path) -> None:
    (home / "elsewhere").mkdir()
    (home / PLACE).parent.mkdir(parents=True)
    os.symlink(home / "elsewhere", home / PLACE)


def a_pipe(home: Path) -> None:
    (home / PLACE).parent.mkdir(parents=True)
    os.mkfifo(home / PLACE)


def taken(*counts):
    def prepare(home: Path) -> None:
        a_folder(home)
        for count in counts:
            (home / f"{PLACE}.saw-held-{STAMP}{'' if count == 1 else f'-{count}'}").write_text("taken")
    return prepare


def held(*suffixes, free=True):
    def prepare(home: Path) -> None:
        (home / PLACE).parent.mkdir(parents=True)
        for suffix in suffixes:
            a_folder(home, f"{PLACE}.saw-held-{suffix}")
        if not free:
            (home / PLACE).write_text("arrived")
    return prepare


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows holds folders apart")
class HoldingAsideMatchesMain(HostDenialActsCase):

    def test_each_kind_of_entry_is_moved_aside_as_main_moves_it(self):
        for name, prepare in {"folder": a_folder, "file": a_file, "link": a_link, "pipe": a_pipe,
                              "nothing": lambda home: None}.items():
            for op in ("move", "move_and_back"):
                with self.subTest(name, op=op):
                    self.assert_same(prepare, [self.step(op, PLACE)])

    def test_a_name_taken_beside_it_is_passed_over_as_main_passes_it(self):
        for counts in ((1,), (1, 2), (2,), tuple(range(1, 101))):
            with self.subTest(taken=len(counts)):
                self.assert_same(taken(*counts), [self.step("move", PLACE)])

    def test_what_changed_after_it_was_held_stays_where_it_is(self):
        for prepare in (a_folder, a_file, a_link):
            with self.subTest(prepare.__name__):
                self.assert_same(prepare, [self.step("move", PLACE, swap=True)])

    @unittest.skipUnless(sys.platform == "linux", "macOS names files in UTF-8 only")
    def test_a_name_that_is_not_utf_8_is_moved_and_put_back_as_main_does(self):
        place = os.fsencode(PLACE) + b"\xff"
        self.assert_same(lambda home: a_folder(home, place), [self.step("move", place), self.step("put_back", place, keeps="no")])

    def test_what_was_moved_aside_is_put_back_as_main_puts_it_back(self):
        move, arrive = self.step("move", PLACE), self.step("arrive", PLACE)
        back = {keeps: self.step("put_back", PLACE, keeps=keeps) for keeps in ("no", "yes", "error")}
        cases = {"nothing held": (lambda home: (home / PLACE).parent.mkdir(parents=True), [back["no"]]),
                 "free": (a_folder, [move, back["no"], back["no"]]), "taken": (a_folder, [move, arrive, back["no"]]),
                 "kept aside": (a_folder, [move, back["yes"]]), "cannot tell": (a_folder, [move, back["error"]]),
                 "the newest": (a_folder, [move, arrive, move, back["no"], back["no"]]),
                 "newer than older ones": (lambda home: (held("20250101T000000Z")(home), a_folder(home)), [move, back["no"]]),
                 "no folder": (lambda home: None, [back["no"]]),
                 "folder is a file": (lambda home: (home / ".local").write_text("x"), [back["no"]])}
        for name, (prepare, steps) in cases.items():
            with self.subTest(name):
                self.assert_same(prepare, steps)

    def test_an_entry_beside_it_saw_did_not_move_is_left_where_main_puts_it_back(self):
        sides = self.sides(held(STAMP), [self.step("put_back", PLACE, keeps="no")])
        self.assertEqual(sides["main"][0]["steps"], ["put-back"])
        self.assertEqual(sides["rust"][0]["steps"], ["not-put-back"])
        self.wipe()
        held(STAMP)(self.home)
        self.assertEqual(sides["rust"][1], home_tree(self.home))

    def test_the_record_names_what_was_moved_and_forgets_what_was_put_back(self):
        self.wipe()
        a_folder(self.home)
        record = self.home / HOLD_RECORD
        moved = self.rust_side([self.step("move", PLACE)], None, None)["steps"][0][0]
        entries = json.loads(record.read_text())["entries"]
        self.assertEqual([[entry["location"], entry["held"]] for entry in entries], [[str(self.home / PLACE), json.loads(moved)]])
        self.assertEqual(self.rust_side([self.step("put_back", PLACE, keeps="no")], None, None)["steps"], ["put-back"])
        self.assertEqual(json.loads(record.read_text())["entries"], [])

    @unittest.skipUnless(sys.platform == "linux", "chattr is Linux's")
    def test_the_administrator_s_unlock_is_decided_and_asked_as_main_s(self):
        not_set, set_, cleared = [0, "-------------- x\n"], [0, "----i--------- x\n"], [0, ""]
        scripts = {"not immutable": [not_set, not_set], "immutable, not saw's": [set_, set_, cleared, not_set],
                   "immutable, clearing fails": [set_, set_, [1, ""]], "immutable, reads back set": [set_, set_, cleared, set_],
                   "lsattr fails": [[1, ""], [None, ""]]}
        for name, script in scripts.items():
            for prepare in (a_folder, a_file):
                with self.subTest(name, entry=prepare.__name__):
                    main = self.assert_same(prepare, [self.step("move", PLACE)], privileged=True, script=script)
                    self.assertTrue(main["asked"])
        empty = lambda home: (home / PLACE).mkdir(parents=True)  # noqa: E731
        main = self.assert_same(empty, [self.step("move", PLACE)], privileged=True, script=[set_, set_])
        self.assertEqual(len(main["asked"]), 1)
        self.assertEqual(self.assert_same(a_folder, [self.step("move", PLACE)], privileged=False, script=[])["asked"], [])


if __name__ == "__main__":
    unittest.main()
