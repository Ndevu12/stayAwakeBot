"""saw-domains' application-bundle check answers as main's does, on the same fixture trees."""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import verify
from stayawake.bots.security.hygiene import app_bundle, document
from stayawake.bots.security.hygiene.outcome import CheckOutcome
from stayawake.utils.json_documents import versioned
from tests.support.rust_probe import ProbeCase

APPENDED = b"module.exports = 1;\n" + b" " * 60 + b"x" * 50 + b"\n"
NBSP_APPENDED = b"a();\r\n" + " ".encode() * 30 + b"\xff\xfe" + b"y" * 45 + b"\r\n\r\n"
SHORT_PAD = b"b();\n" + b" " * 49 + b"z" * 80 + b"\n"
SPREAD_BODY = b"c();\n" + b"\t" * 55 + b"q" * 10 + b"\n" + b"\x1c r" * 15 + b"\n" + b"\n" * 3
CLEAN = b"function f() { return 1; }\n" * 20
CAN_CHMOD = hasattr(os, "geteuid") and os.geteuid() != 0


def verdict(scan):
    if scan is None:
        return None
    if "raises" in scan:
        kind, message = scan["raises"]
        error = type(kind, (Exception,), {})(message)

        def raising(_directory):
            raise error
        return raising
    fields = {name: scan[name] for name in ("markers", "scanned_clean", "too_large", "partial", "error", "unread")
              if name in scan}
    return lambda directory: verify.DirVerdict(path=str(directory), **fields)


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class HostAppBundleMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_app_bundle_probe"

    def write(self, relative, data=APPENDED):
        path = self.work / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def locked(self, path):
        if CAN_CHMOD:
            path.chmod(0)
            self.addCleanup(path.chmod, 0o755)

    def fixture_bases(self):
        apps, data, flat = self.work / "apps", self.work / "data", self.work / "flat"
        self.write("apps/Some App/resources/app/main.js")
        self.write("apps/Some App/resources/app/lib/clean.mjs", CLEAN)
        self.write("apps/.hidden/resources/app/a.cjs")
        self.write("apps/Foo.app/Contents/Resources/app/b.JS", NBSP_APPENDED)
        self.write("apps/x/y/z/resources/app.asar.unpacked/c.js", SPREAD_BODY)
        self.write("apps/x/y/z/resources/app.asar.unpacked/d.js", SHORT_PAD)
        self.write("apps/resources/app/inner/resources/app/e.js")
        self.write("apps/Some App/resources/app/notes.txt")
        (apps / "Linked App").symlink_to(apps / "Some App")
        (apps / "Some App/resources/app/gone.js").symlink_to(self.work / "nowhere.js")
        os.mkfifo(apps / "Some App/resources/app/pipe.js")
        self.write("apps/Some App/resources/app/locked.js")
        self.locked(apps / "Some App/resources/app/locked.js")
        self.write("apps/Some App/resources/app/shut/hidden.js")
        self.locked(apps / "Some App/resources/app/shut")
        with open(self.write("apps/Big/resources/app/huge.js", b""), "wb") as handle:
            handle.truncate(65 * 1024 * 1024)
        self.write("data/Editor/1.2/module.js")
        self.write("data/Editor/" + "/".join("d" * 6) + "/at-the-bound.js")
        self.write("data/Editor/" + "/".join("d" * 8) + "/beyond.js")
        self.write("data/Quiet/closed/x.js")
        self.locked(data / "Quiet/closed")
        self.write("flat/org.x/x86_64/stable/active/files/resources/app/f.js")
        (self.work / "shut-base").mkdir()
        self.locked(self.work / "shut-base")
        return {"bundles": [str(apps), str(self.work / "missing")], "data": [str(data)],
                "packaged": [[str(flat), list(app_bundle._LEAF_BURIED_DEEPER_BY_PACKAGING["flatpak"])],
                             [str(self.work / "shut-base"), ["*"]]]}

    def main_answer(self, request):
        bases = request["bases"]
        with mock.patch.object(app_bundle, "_bundle_bases", lambda: [Path(p) for p in bases["bundles"]]), \
                mock.patch.object(app_bundle, "_packaged_bases",
                                  lambda: [(Path(p), tuple(g)) for p, g in bases["packaged"]]), \
                mock.patch.object(app_bundle, "_data_bases", lambda: [Path(p) for p in bases["data"]]):
            if request["ask"] == "roots":
                unlistable = []
                roots = app_bundle.app_bundle_js_roots(unlistable)
                return [[[str(r.path), r.max_depth, r.is_a_bundle] for r in roots], [str(p) for p in unlistable]]
            scanner = verdict(request["scan"])
            if scanner is None:
                issues = app_bundle.check_app_bundles()
            else:
                with mock.patch.object(verify, "verify_dir", scanner):
                    issues = app_bundle.check_app_bundles(verify=True)
        if request["ask"] == "check":
            return json.dumps([i.to_dict() for i in issues])
        outcome = CheckOutcome("application bundles", "found", tuple(issues))
        with mock.patch.object(document, "live_process_scope_note", return_value=""):
            return json.dumps(versioned("audit", document.as_document([outcome])), indent=2)

    def test_roots_and_findings_match_main(self):
        bases = self.fixture_bases()
        scans = [None, {"markers": ["marker-a", "marker-b"]}, {"scanned_clean": True}, {"too_large": True},
                 {"partial": True, "unread": ["a folder", "a link"]}, {"partial": True}, {"error": "boom"},
                 {"error": ""}, {}, {"raises": ["PermissionError", "denied"]}]
        requests = [{"ask": "roots", "bases": bases}] + [{"ask": "check", "bases": bases, "scan": s} for s in scans]
        for request, answer in zip(requests, self.probe(requests)):
            with self.subTest(ask=request["ask"], scan=request.get("scan")):
                self.assertEqual(answer, self.main_answer(request))

    def test_a_path_that_is_not_utf8_prints_as_main_prints_it(self):
        app = self.work / "home" / os.fsdecode(b"Odd\xff App") / "resources" / "app"
        app.mkdir(parents=True)
        (app / "main.js").write_bytes(APPENDED)
        names = [b"x\xff.js", b"x .js", b"n" * 100 + b"\xe2\x82" + b"t" * 40 + b".js"]
        for name in names:
            (app / os.fsdecode(name)).write_bytes(APPENDED)
            self.locked(app / os.fsdecode(name))
        bases = {"bundles": [str(self.work / "home")], "packaged": [], "data": []}
        requests = [{"ask": ask, "bases": bases, "scan": None} for ask in ("check", "document")]
        expected = [self.main_answer(request) for request in requests]
        self.assertEqual(self.probe(requests), expected)
        self.assertIn("Odd\\udcff App", expected[0])
        self.assertTrue(any("Odd  App" in found["detail"] for found in json.loads(expected[1])["findings"]))
        if CAN_CHMOD:
            unreadable = [i for i in json.loads(expected[0]) if i["id"] == "app-bundle-module-unreadable"]
            self.assertIn("3 of them", unreadable[0]["detail"])
            self.assertIn("...", unreadable[0]["detail"])

    def test_a_tree_past_its_file_limit_is_reported_cut_short(self):
        many = self.work / "many" / "App" / "resources" / "app"
        many.mkdir(parents=True)
        for index in range(app_bundle._MAX_FILES_PER_ROOT + 3):
            (many / f"m{index:05}.js").write_bytes(b"")
        (many / "zz.js").write_bytes(APPENDED)
        request = {"ask": "check", "bases": {"bundles": [str(self.work / "many")], "packaged": [], "data": []},
                   "scan": None}
        self.assertEqual(self.probe([request]), [self.main_answer(request)])

    def test_tails_match_main(self):
        contents = [APPENDED, NBSP_APPENDED, SHORT_PAD, SPREAD_BODY, CLEAN, b"", b"x" * 89, b"\n" * 200,
                    b" " * 70 + b"\xed\xa0\x80" * 20 + b"\xf0\x9f" + b"w" * 30, b"\r\r\n" * 40]
        paths = [self.write(f"tails/{index}.js", data) for index, data in enumerate(contents)]
        os.mkfifo(self.work / "tails/fifo.js")
        paths += [self.work / "tails/fifo.js", self.work / "tails/absent.js"]
        answers = self.probe([{"ask": "tail", "path": str(p)} for p in paths])
        for path, answer in zip(paths, answers):
            lines, how = app_bundle._tail_lines(path)
            shape = app_bundle._appended_line(lines) if lines else None
            with self.subTest(path=path.name):
                self.assertEqual(answer, [how, [line.hex() for line in lines], list(shape) if shape else None])

    def test_named_locations_and_verdicts_match_main(self):
        lists = [["/a"], ["/a", "/b", "/a"], [f"/p{i}" for i in range(12)], ["/" + "long" * 60, "/x"]]
        verdicts = [{"markers": ["m"]}, {"scanned_clean": True}, {"too_large": True, "partial": True},
                    {"partial": True, "unread": ["u"]}, {"error": "e"}, {}]
        answers = self.probe([{"ask": "named", "paths": p} for p in lists]
                             + [{"ask": "verdict", "verdict": v} for v in verdicts])
        expected = [app_bundle._named([Path(p) for p in paths]) for paths in lists]
        for fields in verdicts:
            scan = app_bundle._from_verdict(verify.DirVerdict(path="/d", **fields))
            expected.append([list(scan.markers), scan.stopped_by, scan.asked, scan.blocked, scan.ran])
        self.assertEqual(answers, expected)


if __name__ == "__main__":
    unittest.main()
