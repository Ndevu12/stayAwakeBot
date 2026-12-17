"""saw-domains' runner check and `saw watch` self-check answer as main's do, on the same fixture homes,
service listings and watcher state. Unreadable fixtures that need a named pipe or file modes run only
off Windows, and the mode fixture is skipped as root, who reads every file. Names and variables that are
not UTF-8 are tried only where the system holds them as bytes."""
import importlib
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.hygiene import document, outcome, runner, watching
from stayawake.bots.security.watchstate import Matter
from stayawake.utils.json_documents import versioned
from tests.support.rust_probe import ProbeCase

LAUNCHCTL = "PID\tStatus\tLabel\n-\t0\tactions.runner.acme.box\n12\t0\tcom.apple.x\n\n7 0 \u00e9t\u00e9.\u4e00\n"
SYSTEMCTL = ("actions.runner.acme.box.service loaded active running Runner\nactions.runner.zed.svc loaded\n"
             "dbus.service loaded\r\n\u2028cron.service enabled\n")
WRONG_COLUMN = "PID Status Label\n1 0 0\n2 0 com.apple.x\n3 0 1.2\n"


BYTES_SYSTEM = os.name != "nt"
NOT_UTF8 = b"r\xffnner-h\xe9me"


def _path_given(path):
    return {"hex": os.fsencode(path).hex()} if BYTES_SYSTEM else str(path)


def _main_answer(issues, predicate, services):
    found = outcome.run_probe("runner", lambda: issues, certifies_surface=True)
    with mock.patch.object(document, "live_process_scope_note", return_value=""):
        written = json.dumps(versioned("audit", document.as_document([found])), indent=2)
    return [json.dumps([issue.to_dict() for issue in issues]), predicate, services, written]


def _key(argv):
    return " ".join(argv)


def _every_listing(output):
    return {_key(argv): output for _name, argv, _fields in runner._service_listings()}


LISTING_SETS = [
    {},
    {_key(["launchctl", "list"]): LAUNCHCTL},
    {**_every_listing(SYSTEMCTL), _key(["launchctl", "list"]): LAUNCHCTL},
    {_key(["launchctl", "list"]): WRONG_COLUMN},
    _every_listing(""),
    {**_every_listing(""), _key(["systemctl", "--system", "list-units", "--type=service", "--all", "--no-legend",
                                 "--plain"]): SYSTEMCTL},
    _every_listing("a/b.c\nx=y.z\n.hidden\nend.\n"),
]


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class RunnerMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_runner_probe"

    def _homes(self):
        homes = {}
        homes["empty"] = self.work / "empty"
        homes["empty"].mkdir()
        homes["installed"] = self.work / "installed"
        (homes["installed"] / "runner").mkdir(parents=True)
        (homes["installed"] / "runner" / ".runner").write_text("{}")
        (homes["installed"] / "actions-runner" / ".runner").mkdir(parents=True)
        homes["file-in-the-way"] = self.work / "file-in-the-way"
        homes["file-in-the-way"].mkdir()
        (homes["file-in-the-way"] / "runner").write_text("not a folder")
        if hasattr(os, "mkfifo"):
            homes["pipe"] = self.work / "pipe"
            (homes["pipe"] / "actions-runner").mkdir(parents=True)
            os.mkfifo(homes["pipe"] / "actions-runner" / ".runner")
            (homes["pipe"] / "runner").mkdir()
            (homes["pipe"] / "runner" / ".runner").write_text("{}")
        if os.name != "nt" and os.geteuid() != 0:
            homes["no-access"] = self.work / "no-access"
            (homes["no-access"] / "runner").mkdir(parents=True)
            (homes["no-access"] / "runner" / ".runner").write_text("{}")
            (homes["no-access"] / "runner" / ".runner").chmod(0)
            self.addCleanup((homes["no-access"] / "runner" / ".runner").chmod, 0o600)
        if BYTES_SYSTEM:
            try:
                odd = self.work / os.fsdecode(NOT_UTF8)
                (odd / "runner").mkdir(parents=True)
                (odd / "runner" / ".runner").write_text("{}")
                (odd / "actions-runner").mkdir()
                os.mkfifo(odd / "actions-runner" / ".runner")
                homes["not-utf8"] = odd
            except OSError:
                print("skipped: this file system refuses a name that is not UTF-8", file=sys.stderr)
        return homes

    def _main_candidates(self, home):
        with mock.patch.object(Path, "home", return_value=home):
            importlib.reload(runner)
            try:
                return ([_path_given(d) for d in runner._RUNNER_DIR_CANDIDATES],
                        [_path_given(d) for d in runner.user_runner_dirs()])
            finally:
                importlib.reload(runner)

    def test_the_candidate_folders_are_main_s(self):
        homes = [self.work / "home", Path(str(self.work / "trailing") + os.sep), Path(os.sep)]
        if BYTES_SYSTEM:
            homes.append(self.work / os.fsdecode(NOT_UTF8))
        answers = self.probe([{"ask": "candidates", "home": _path_given(home)} for home in homes])
        self.assertEqual(answers, [list(self._main_candidates(home)) for home in homes])

    def test_each_fixture_home_and_listing_set_yields_main_s_findings(self):
        homes = self._homes()
        if "pipe" not in homes:
            print("skipped: the named-pipe fixture needs mkfifo", file=sys.stderr)
        requests, expected = [], []
        for name, home in homes.items():
            candidates = [home / "actions-runner", home / "runner", self.work / "absent-system"]
            for outputs in LISTING_SETS:
                with mock.patch.object(runner, "_RUNNER_DIR_CANDIDATES", tuple(candidates)), \
                        mock.patch.object(runner, "_run_tool", side_effect=lambda cmd, o=outputs: o.get(_key(cmd))):
                    expected.append(_main_answer(runner.check_runner_persistence(), runner.services_predicate(),
                                                 runner._runner_services()))
                requests.append({"ask": "check", "candidates": [_path_given(c) for c in candidates], "outputs": outputs,
                                 "home": name})
        answers = self.probe(requests)
        for request, answer, wanted in zip(requests, answers, expected):
            with self.subTest(home=request["home"]):
                if request["home"] == "not-utf8":
                    self.assertIn(json.dumps(os.fsdecode(NOT_UTF8))[1:-1], wanted[0])
                    self.assertIn("r nner-h me", wanted[3])
                self.assertEqual(answer, wanted)

    def test_fields_labels_and_listings_are_read_as_main_reads_them(self):
        outputs = [LAUNCHCTL, SYSTEMCTL, WRONG_COLUMN, "", "\n\n", "one\x1ctwo\x85three\u3000four\x0bfive"]
        fields = ["com.apple.x", "a-b.c", "a-b.c-d", "\u00b2.x", "\u00b2.\u0663", "\u4e00.\u4e8c", "a.\u02b0",
                  "x.\u0301", "1.\u2160", "1.\u0345", "a..b", "", ".", "a.b/c", "a\\b.c", "1.2", "actions.runner.x"]
        requests = [{"ask": "fields", "output": out} for out in outputs]
        requests += [{"ask": "label_shaped", "fields": fields}, {"ask": "listings"}]
        expected = [[runner._launchctl_fields(out), runner._systemctl_fields(out)] for out in outputs]
        expected += [[runner._label_shaped(f) for f in fields],
                     [[name, argv] for name, argv, _fields in runner._service_listings()]]
        self.assertEqual(self.probe(requests), expected)

    def test_this_host_s_listings_are_parsed_as_main_parses_them(self):
        live = [runner._run_tool(argv) for _name, argv, _fields in runner._service_listings()]
        outputs = {_key(argv): out for (_name, argv, _fields), out in zip(runner._service_listings(), live)
                   if out is not None}
        candidates = [self.work / "absent-runner"]
        requests = [{"ask": "fields", "output": out} for out in outputs.values()]
        requests.append({"ask": "check", "candidates": [_path_given(c) for c in candidates], "outputs": outputs})
        expected = [[runner._launchctl_fields(out), runner._systemctl_fields(out)] for out in outputs.values()]
        with mock.patch.object(runner, "_RUNNER_DIR_CANDIDATES", tuple(candidates)), \
                mock.patch.object(runner, "_run_tool", side_effect=lambda cmd: outputs.get(_key(cmd))):
            expected.append(_main_answer(runner.check_runner_persistence(), runner.services_predicate(),
                                         runner._runner_services()))
        self.assertEqual(self.probe(requests), expected)

    def test_this_host_s_listings_are_read_where_main_reads_them(self):
        listings = runner._service_listings()
        argvs = [argv for _name, argv, _fields in listings] + [["saw-no-such-listing-tool"]]
        answers = self.probe([{"ask": "read_listing", "argv": argv} for argv in argvs])
        self.assertIsNone(answers[-1])
        for (_name, argv, fields), answer in zip(listings, answers):
            main = runner._run_tool(argv)
            with self.subTest(listing=_key(argv)):
                self.assertEqual((answer is None, bool(answer and fields(answer))),
                                 (main is None, bool(main and fields(main))))

    @unittest.skipUnless(BYTES_SYSTEM and shutil.which("sh") and shutil.which("od"), "needs a byte environment, sh and od")
    def test_a_variable_that_is_not_utf8_reaches_a_listing_program_as_main_passes_it(self):
        argv = ["sh", "-c", 'printf %s "$SAW_RUNNER_PROBE" | od -An -tx1']
        with mock.patch.dict(os.environb, {b"SAW_RUNNER_PROBE": b"caf\xe9"}):
            answers = self.probe([{"ask": "read_listing", "argv": argv}])
            wanted = runner._run_tool(argv)
        self.assertEqual(wanted.split(), ["63", "61", "66", "e9"])
        self.assertEqual(answers, [wanted])


def _main_self_check(case):
    raises = case.get("raises", {})

    def source(name, value):
        def answer(*_args, **_kwargs):
            if raises.get("at") == name:
                raise type(raises["kind"], (Exception,), {})(raises["message"])
            return value
        return answer

    open_matters = source("open", [Matter(kind, "", False) for kind in case["open"]])
    with mock.patch.object(watching.watchack, "settled", return_value={}), \
            mock.patch.object(watching.watchstate, "still_open", side_effect=open_matters):
        try:
            issues = watching.check_self_check(
                placed=source("placed", case["placed"]), verdict=source("verdict", case["verdict"]),
                running=source("running", case["running"]), supported=source("supported", case["supported"]),
                record=lambda: {}, clock=lambda: 0.0, placed_since=lambda: None, acknowledged=lambda: None)
        except Exception as raised:
            return {"raised": type(raised).__name__}
    return {"issues": json.dumps([issue.to_dict() for issue in issues])}


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class SelfCheckMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_runner_probe"

    def test_every_schedule_state_and_open_matter_yields_main_s_issues(self):
        cases = []
        for supported in (True, False):
            for placed in (True, False):
                for verdict in ("pristine", "altered", "absent", "unreadable"):
                    for running in (True, False):
                        for open_kinds in ([], ["not-shown"], ["not-checking"], ["came-back", "not-stopped"],
                                           ["not-stopped", "came-back", "not-checking", "not-shown"]):
                            cases.append({"supported": supported, "placed": placed, "verdict": verdict,
                                          "running": running, "open": open_kinds})
        for at in ("supported", "placed", "verdict", "running", "open"):
            cases.append({"supported": True, "placed": True, "verdict": "pristine", "running": True, "open": [],
                          "raises": {"at": at, "kind": "PermissionError", "message": "denied"}})
        answers = self.probe([{"ask": "self_check", **case} for case in cases])
        self.assertEqual(answers, [_main_self_check(case) for case in cases])


if __name__ == "__main__":
    unittest.main()
