"""saw-engine reads, changes and writes a repository's push record the same way main does: the same
entries read from what either one wrote, byte for byte the same record written, and a record main
cannot read never loaded."""
import hashlib
import json
import os
import shutil
import unittest
from unittest import mock

from stayawake.bots.security import push_record, records
from tests.support.push_record_sandbox import PushRecordSandbox

ENTRIES = {"pending": [{"path": "a.js", "oid": "o1", "commit": "c1", "link": True, "role": "served",
                        "extra": {"n": [1, 2.5, None, 10 ** 30, -0.0, 1e16], "\u00fc": "\u65e5\u672c \U0001f600"}},
                       {"path": "\udc80b.js", "oid": "o2", "commit": "c2"}],
           "unlisted": [{"commit": "c3", "role": "pushed", "parents": ["p1", "p2"], "note": "\u00e9\x7f\n"}]}
FILTERED = {"verified": ["k-one", 2, None, "k-two", "\udc80", "k-one", True, "\u00e9"],
            "pending": [*ENTRIES["pending"], {"path": 1, "oid": "o", "commit": "c"}, {"path": "a", "oid": "o"},
                        "not an object", 7, None, {"path": "x", "oid": "o", "commit": None}],
            "unlisted": [*ENTRIES["unlisted"], {"commit": "c4", "role": "r", "parents": []},
                         {"commit": "c5", "role": "r", "parents": ["p", 3]},
                         {"commit": "c6", "role": "r", "parents": "p"},
                         {"commit": "c7", "parents": ["p"]}, {"commit": 8, "role": "r", "parents": []}, ["a list"]]}
ODD = ('{"policy": "stale", "verified": ["k-odd"], "pending": [{"path": "a", "oid": "o", "commit": "c", "path": "b", '
       '"n": NaN, "m": -Infinity, "big": 123456789012345678901234567890, "f": 1e400, "e": 1.0e-7}], '
       '"unlisted": {"not": "a list"}, "policy": "%s"}')
WRONG_TYPES = '{"policy": "%s", "verified": "not a list", "pending": {"path": "a"}, "unlisted": "text"}'
NESTED = '{"policy": "%s", "verified": ["k1"], "pending": [{"path": "a", "oid": "o", "commit": "c", "x": %s%s}]}'
MARKS = [["new.js", "o9"], ["\udc80new.js", "o9"], ["a.js", "o1"]]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class ThePushRecordMatchesMain(PushRecordSandbox):

    def test_each_record_is_read_changed_and_written_as_main_does(self):
        a = self.policies["a"]
        seeds = {"no record": None, "filters": json.dumps({"policy": a, **FILTERED}), "odd values": ODD % a,
                 "wrong types": WRONG_TYPES % a,
                 "malformed": "{not json", "not an object": "[1, 2]", "not text": b"{\"policy\": \"\xff\"}"}
        louder = {"malformed": ["unreadable", "NotJson"], "not an object": ["unreadable", "NotAnObject"],
                  "not text": ["unreadable", "NotText"]}
        for name, seed in seeds.items():
            for policy in ("a", "b", None):
                case = {"policy": policy, "mark": MARKS, "save": True}
                with self.subTest(seed=name, policy=policy):
                    found = self._compare(f"{name}-{policy}", case, seed, louder=louder.get(name))
                    self.assertIs(found["saved"], True)
        found = self._compare("kept-entries", {"policy": "a", "save": True}, json.dumps({"policy": a, **FILTERED}))
        self.assertEqual(json.loads(found["loaded"])["verified"], sorted(["k-one", "k-two", "\udc80", "\u00e9"]))
        self.assertEqual(json.loads(found["loaded"])["pending"], ENTRIES["pending"])

    def test_main_reads_what_the_rust_writes(self):
        case = {"policy": "a", "mark": MARKS, "save": True, **ENTRIES}
        main = self._compare("rust-writes", case)
        written = self.root / "rust" / "rust-writes" / "cache"
        with mock.patch.dict(os.environ, self._env(written), clear=True):
            read = push_record.load(self.git_dir, self.policies["a"])
        self.assertEqual(self._form(read).encode(), self._where(written).read_bytes())
        self.assertEqual(read.pending, ENTRIES["pending"])
        self.assertEqual(main["verified_after"], 3)

    def test_a_link_and_a_record_folder_inside_a_repository_give_an_empty_record(self):
        seed = json.dumps({"policy": self.policies["a"], **FILTERED})
        linked = self._compare("linked", {"policy": "a", "mark": MARKS, "save": True}, seed, link=True,
                               louder=["unreadable", "Link"])
        self.assertEqual((linked["verified"], linked["saved"]), (0, ["not written"]))
        self.new_repo("main/inside")
        self.new_repo("rust/inside")
        inside = self._compare("inside", {"policy": "a", "mark": MARKS, "save": True}, seed, cache="cache")
        self.assertEqual((inside["problem"], inside["saved"]), (["not kept", records.NOT_KEPT], ["not kept", records.NOT_KEPT]))

    def test_a_record_main_cannot_read_for_its_nesting_is_never_loaded(self):
        limit, a = self._probe([{"op": "limit"}])[0], self.policies["a"]

        def nested(depth: int) -> str:
            return NESTED % (a, "[" * (depth - 3), "]" * (depth - 3))

        def main_refuses(depth: int) -> bool:
            cache = self.root / "deep" / str(depth)
            cache.mkdir(parents=True)
            self._seed(cache, nested(depth))
            try:
                with mock.patch.dict(os.environ, self._env(cache), clear=True):
                    push_record.load(self.git_dir, a)
            except RecursionError:
                return True
            return False

        reads, refuses = 4, 8
        while not main_refuses(refuses):
            reads, refuses = refuses, refuses * 2
        while refuses - reads > 1:
            middle = (reads + refuses) // 2
            reads, refuses = (reads, middle) if main_refuses(middle) else (middle, refuses)
        for depth, problem in ((refuses, ["unreadable", "TooDeep"]), (limit + 1, ["unreadable", "TooDeep"]), (limit, None)):
            with self.subTest(depth=depth, main_refuses_from=refuses):
                cache = self.root / "rust" / f"deep-{depth}"
                cache.mkdir(parents=True)
                self._seed(cache, nested(depth))
                found = self._rust_cycle(cache, {"policy": "a"})
                self.assertEqual((found["problem"], found["verified"]), (problem, 0 if problem else 1))
        self.assertEqual(self._compare("at-the-limit", {"policy": "a", "save": True}, nested(limit))["verified"], 1)

    def test_the_verified_cap_holds_at_its_boundary(self):
        keys = [hashlib.sha1(str(n).encode()).hexdigest() for n in range(push_record.MAX_VERIFIED - 1)]
        seed = json.dumps({"policy": self.policies["a"], "verified": keys, "pending": [], "unlisted": []})
        found = self._compare("cap", {"policy": "a", "mark": MARKS[:2], "save": True}, seed)
        self.assertEqual((found["verified"], found["verified_after"]), (199_999, 200_000))


if __name__ == "__main__":
    unittest.main()
