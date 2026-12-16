"""saw-act deletes a known worm's staging kit where a denial goes as main's remove_kit does: the same
answers, the same record of the kit's facts and the same home left behind. The record's change and
creation times differ between the two runs and are left out. Its modification time is compared."""
import hashlib
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

from tests.support.host_denial_acts import STAMP, HostDenialActsCase, home_tree

PLACE = ".local/share/place"
CAPTURED = ".local/state/saw/captured"
KIT = {"dependencies": {"axios": "^1.7.0", "socket.io-client": "4"}}
LOCK = {"lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/socket.io-client": {"version": "4.8.1"},
                                           "node_modules/axios": {"version": "1.7.9"}, "node_modules/b": {"version": 2},
                                           "node_modules/é": {"version": "1"}, "node_modules/a": {},
                                           "node_modules/\ud800": {"version": "\udfff"}, "other/c": {"version": "1"},
                                           "node_modules/d": "1.0"}}
MODIFIED_NS = 1_765_000_000_123_456_500


def kit(manifest=KIT, lock=LOCK, relative=PLACE, modified_ns=MODIFIED_NS, extra=None):
    """Prepare a kit: its manifest, its lockfile, a module folder and what `extra` adds."""
    def prepare(home: Path) -> None:
        place = home / relative
        (place / "node_modules" / "axios" / "lib").mkdir(parents=True)
        (place / "node_modules" / "axios" / "lib" / "index.js").write_text("module.exports = {}")
        (place / "loose.js").write_text("x")
        for name, content in (("package.json", manifest), ("package-lock.json", lock)):
            if content is not None:
                (place / name).write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
        if extra:
            extra(home, place)
        os.utime(place, ns=(modified_ns, modified_ns))
    return prepare


def nested_lock(depth: int) -> bytes:
    """A lockfile holding LOCK's packages beside a list nested `depth` deep."""
    return b'{"deep": ' + b"[" * depth + b"]" * depth + b", " + json.dumps(LOCK)[1:].encode()


def _link_out(home: Path, place: Path) -> None:
    (home / "outside").mkdir()
    (home / "outside" / "kept").write_text("kept")
    os.symlink(home / "outside", place / "node_modules" / "to-outside")


def _closed(home: Path, place: Path) -> None:
    (place / "closed").mkdir()
    (place / "closed" / "inner").mkdir()
    (place / "closed").chmod(0o500)


def _manifest_link(home: Path, place: Path) -> None:
    (home / "real.json").write_text(json.dumps(KIT))
    (place / "package.json").unlink()
    os.symlink(home / "real.json", place / "package.json")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows holds folders apart")
class RemovingAKitMatchesMain(HostDenialActsCase):

    def remove(self, relative=PLACE, **more):
        return self.step("remove", relative, capture=os.fsencode(self.home / CAPTURED).hex(), **more)

    def test_a_kit_is_removed_and_recorded_as_main_does(self):
        main = self.assert_same(kit(), [self.remove()])
        self.assertEqual(main["steps"][0][0], True)
        main = self.assert_same(kit(), [self.remove(), self.remove()])
        self.assertEqual(main["steps"][1], [False, None, False, False])

    def test_each_lockfile_is_recorded_as_main_records_it(self):
        locks = {"none": None, "empty": b"", "not json": b"{ nope", "a list": b"[1]", "no packages": {"x": 1},
                 "packages a list": {"packages": [1]}, "packages empty": {"packages": {}}, "utf-16": json.dumps(LOCK).encode("utf-16"),
                 "not utf-8": b'{"packages": {"node_modules/\xff": {}}}', "too large": b" " * (2 * 1024 * 1024 + 1),
                 "nested deep": nested_lock(5_000)}
        for name, lock in locks.items():
            with self.subTest(name):
                self.assert_same(kit(lock=lock), [self.remove()])

    def rust_record(self, lock: bytes):
        """Remove a kit with this lockfile on the Rust side alone. Returns its answer and its record."""
        self.wipe()
        kit(lock=lock)(self.home)
        answer = self.rust_side([self.remove()], None, None)
        return answer, json.loads((self.home / CAPTURED / f"staging-kit-{STAMP}.json").read_text())

    def test_a_lockfile_past_main_s_depth_is_read_as_a_shallow_one(self):
        deep = nested_lock(300_000)
        self.wipe()
        kit(lock=deep)(self.home)
        self.assertEqual(self.main_side([self.remove()], None, None)["steps"], [{"stopped": True}])
        shallow_answer, shallow = self.rust_record(nested_lock(1))
        deep_answer, record = self.rust_record(deep)
        self.assertEqual(deep_answer, shallow_answer)
        self.assertEqual(record["packages"], shallow["packages"])
        self.assertEqual(record["package_lock_sha256"], hashlib.sha256(deep).hexdigest())

    def test_a_manifest_larger_than_detection_reads_is_left_where_main_removes_it(self):
        manifest = json.dumps(KIT).encode().ljust(64 * 1024 + 1)
        sides = self.sides(kit(manifest=manifest), [self.remove()])
        self.assertEqual(sides["main"][0]["steps"], [[True, None, False, False]])
        self.assertEqual(sides["rust"][0]["steps"], [[False, None, False, False]])
        self.wipe()
        kit(manifest=manifest)(self.home)
        self.assertEqual(sides["rust"][1], home_tree(self.home))

    def test_a_kit_whose_facts_cannot_be_recorded_is_left_where_main_removes_it(self):
        def captured_is_a_file(home: Path, place: Path) -> None:
            (home / CAPTURED).parent.mkdir(parents=True)
            (home / CAPTURED).write_text("a file")
        sides = self.sides(kit(extra=captured_is_a_file), [self.remove()])
        left = json.dumps(str(self.home / f"{PLACE}.saw-removing-{STAMP}"))
        self.assertEqual(sides["main"][0]["steps"], [[True, None, False, False]])
        self.assertEqual(sides["rust"][0]["steps"], [[False, left, False, True]])

    def test_each_time_is_written_as_main_writes_it(self):
        for modified in (0, 500, 1_500, 2_500, 4_500, 12_500, 999_999_500, 1_700_000_000_000_000_500, 1_700_000_000_999_999_501,
                         1_765_000_000_000_000_000, 1_765_000_000_123_456_789, *([-1_000_000_500] if sys.platform == "linux" else [])):
            with self.subTest(modified=modified):
                self.assert_same(kit(modified_ns=modified), [self.remove()])

    def test_what_is_not_the_kit_is_left_as_main_leaves_it(self):
        cases = {"another key": kit(manifest={**KIT, "scripts": {}}), "another package": kit(manifest={"dependencies": {"left-pad": "1"}}),
                 "no manifest": kit(manifest=None), "manifest not json": kit(manifest=b"{"),
                 "manifest a link": kit(extra=_manifest_link), "nothing there": lambda home: None,
                 "a file": lambda home: (home / ".local" / "share").mkdir(parents=True) or (home / PLACE).write_text("x")}
        for name, prepare in cases.items():
            with self.subTest(name):
                self.assert_same(prepare, [self.remove()])

    def test_a_link_to_a_kit_is_left_as_main_leaves_it(self):
        def prepare(home: Path) -> None:
            kit(relative="real-kit")(home)
            (home / PLACE).parent.mkdir(parents=True)
            os.symlink(home / "real-kit", home / PLACE)
        self.assert_same(prepare, [self.remove()])

    def test_what_cannot_be_removed_is_left_as_main_leaves_it(self):
        for name, extra in {"a link out": _link_out, "a closed folder": _closed}.items():
            with self.subTest(name):
                self.assert_same(kit(extra=extra), [self.remove()])

    def test_a_kit_held_aside_is_removed_under_the_location_s_name(self):
        aside = f"{PLACE}.saw-held-20250101T000000Z"
        named_for = os.fsencode(self.home / PLACE).hex()
        self.assert_same(kit(relative=aside), [self.remove(aside, named_for=named_for)])

    def test_a_taken_removing_name_and_a_missing_capture_folder_answer_as_main(self):
        def taken(home: Path, place: Path) -> None:
            (place.parent / f"place.saw-removing-{STAMP}").mkdir()
        self.assert_same(kit(extra=taken), [self.remove()])

    def test_a_record_named_for_the_same_second_is_kept_where_main_writes_over_it(self):
        def earlier(home: Path, place: Path) -> None:
            (home / CAPTURED).mkdir(parents=True)
            (home / CAPTURED / f"staging-kit-{STAMP}.json").write_text("earlier")
        sides = self.sides(kit(extra=earlier), [self.remove()])
        self.assertEqual(sides["rust"][0], sides["main"][0])
        main, rust = (tree for _answer, tree in (sides["main"], sides["rust"]))
        first, second = (os.fsencode(f"{CAPTURED}/staging-kit-{STAMP}{suffix}.json").hex() for suffix in ("", "-2"))
        self.assertNotEqual(main[first][1], b"earlier".hex())
        self.assertNotIn(second, main)
        self.assertEqual(rust[first][1], b"earlier".hex())
        self.assertEqual(rust[second], main[first])

if __name__ == "__main__":
    unittest.main()
