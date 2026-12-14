"""saw-domains' host types answer as main's hygiene types do, for the same values."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from stayawake.bots.security.hygiene import document, models, outcome, process
from stayawake.bots.security.livecode import LiveCode, fingerprint
from stayawake.utils import procsnap
from stayawake.utils.json_documents import versioned
from tests.support.rust_probe import ProbeCase

ISSUE_FIELDS = ("id", "severity", "title", "detail", "remediation", "command", "reference")

ALL_IDS = sorted({*models.ACTIVE_PERSISTENCE_IDS, *models.UNVERIFIED_PERSISTENCE_IDS, *models.UNCONFIRMED_STAGING_IDS,
                  *models.LEFT_OUTSIDE_A_CONTROL_IDS, *models.CREDENTIAL_EXPOSURE_IDS, *models.VERIFY_BEFORE_ROTATE_IDS,
                  *models.UNCHECKED_GATE_IDS, models.BLOCKED_ID, "editor-auto-run", "unlisted"})


def issue(id_, severity="warning", title="A title", detail="Some detail", remediation="A fix", command=None,
          reference=None):
    return {"id": id_, "severity": severity, "title": title, "detail": detail, "remediation": remediation,
            "command": command, "reference": reference}


def wire(value):
    """Write a request as JSON can carry it: text holding a lone surrogate as its code points."""
    if isinstance(value, str):
        return {"points": [ord(ch) for ch in value]} if any(0xD800 <= ord(ch) < 0xE000 for ch in value) else value
    if isinstance(value, dict):
        return {key: wire(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [wire(item) for item in value]
    return value


def main_issue(value):
    return models.HygieneIssue(**{name: value[name] for name in ISSUE_FIELDS})


def main_outcome(value):
    return outcome.CheckOutcome(value["label"], value["state"], tuple(main_issue(i) for i in value["issues"]),
                                value.get("reason"))


def raised(kind_and_message):
    kind, message = kind_and_message
    return type(kind, (Exception,), {})(message)


def outcomes_cases():
    weak = issue("host-drop-artifact-weak", "warning", "Weak", command="saw audit --verify")
    blocked = outcome.blocked_issue("editors", "PermissionError: denied.", certifies_surface=True)
    plain_blocked = outcome.blocked_issue("remote", "OSError: gone.", certifies_surface=False)
    return [
        [],
        [{"label": "a", "state": "checked-clean", "issues": []}],
        [{"label": "a", "state": "found", "issues": [weak, issue("editor-auto-run", "info", "Zed"),
                                                      issue("editor-auto-run", "info", "Atom", reference="")]}],
        [{"label": "a", "state": "found", "issues": [issue("os-service-persistence", title="B service"),
                                                      issue("live-obfuscated-process", title="A process"),
                                                      issue("git-credentials-plaintext", title="Creds"),
                                                      issue("editor-auto-run", "warning", "Ed\x1b[31m ##[x] ::y")]},
         {"label": "editors", "state": "blocked", "issues": [blocked.to_dict()], "reason": "PermissionError: denied."},
         {"label": "remote", "state": "blocked", "issues": [plain_blocked.to_dict()], "reason": "OSError: gone."}],
        [{"label": "a", "state": "unknown", "issues": [models.could_not_read(["/x", "/y"]).to_dict(),
                                                        issue("odd", "", "No severity"),
                                                        issue("host-drop-artifacts-staging", "warning", "Staged")]}],
        [{"label": "a", "state": "found", "issues": [issue("host-drop-artifact-outside-a-control", "warning", "Out",
                                                           detail="d" * 4100)]}],
        [{"label": "a", "state": "found", "issues": [issue("autorun-entry-returned", "info", "Back")]},
         {"label": "b", "state": "blocked", "issues": [plain_blocked.to_dict()], "reason": "x"}],
        [{"label": "a", "state": "found", "issues": [
            issue("editor-auto-run", "warning", "x\U0001F600", command="rm \udcff\u00e9", reference="r\udc80"),
            issue("editor-auto-run", "warning", "x\udc80", detail="d\udc80e", remediation="f\udcff"),
            issue("editor-auto-run", "warning", "x\ue000"), issue("editor-auto-run", "warning", "x "),
            issue("editor-auto-run", "info", "y\udc80", command="\udc80", reference="\U0001F600\udc81"),
            issue("editor-auto-run", "info", "y\uffff"),
            models.could_not_read(["/a\udcff", "/b"]).to_dict()]},
         {"label": "c", "state": "blocked", "reason": "OSError: /p\udc80.",
          "issues": [outcome.blocked_issue("c", "OSError: /p\udc80.", certifies_surface=True).to_dict()]}],
    ]


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class HostModelsMatchMain(ProbeCase):
    package = "saw-domains"
    example = "host_models_probe"

    def ask(self, requests):
        return self.probe([wire(request) for request in requests])

    def test_an_issue_serializes_as_main_does(self):
        values = [issue("x"), issue("y", "info", "T", "D", "R", "saw fix", "https://e"),
                  issue("z", "info", "t\udc80\u00e9", "d\udcff", "r\udc80x", "c\udc80", "\U0001F600\udc81")]
        answers = self.ask([{"ask": "issue", "issue": value} for value in values])
        self.assertEqual(answers, [json.dumps(main_issue(value).to_dict()) for value in values])

    def test_sequencing_matches_main(self):
        sets = [[], *([one] for one in ALL_IDS), ALL_IDS, ["host-drop-artifact-weak", "check-blocked"],
                ["host-drop-artifacts-staging", "host-drop-artifact-outside-a-control"],
                ["git-credentials-plaintext", "persistence-surface-unverified"]]
        requests = [{"ask": "sequencing", "ids": ids, "severity": severity}
                    for ids in sets for severity in ("warning", "info", "unknown")]
        for request, answer in zip(requests, self.ask(requests)):
            ids = request["ids"]
            with self.subTest(ids=ids, severity=request["severity"]):
                self.assertEqual(answer, {
                    "tier": models.incident_tier(set(ids)),
                    "rotation": models.rotation_safety(set(ids)),
                    "order": [models.response_order(i) for i in ids],
                    "ranks": [models.display_rank(i, request["severity"]) for i in ids],
                    "triggers": [i in models.INCIDENT_TRIGGER_IDS for i in ids],
                    "unsafe": [i in models.ROTATION_UNSAFE_IDS for i in ids],
                })

    def test_guidance_and_built_issues_match_main(self):
        answers = self.ask([{"ask": "guidance"}, {"ask": "could_not_read", "paths": ["/a", "/b c"]},
                              {"ask": "could_not_read", "paths": []},
                              {"ask": "could_not_read", "paths": ["/a\udcff\u00e9"]},
                              {"ask": "blocked_issue", "label": "x", "reason": "E: /\udc80.", "certifies": True},
                              {"ask": "blocked_issue", "label": "editors", "reason": "Why.", "certifies": True},
                              {"ask": "blocked_issue", "label": "remote", "reason": "Why.", "certifies": False}])
        self.assertEqual(answers, [
            [models.incident_response_sequence(), models.unconfirmed_staging_note(),
             models.unconfirmed_staging_note(content_scanned=True), models.left_outside_a_control_note(),
             models.left_outside_a_control_note(content_scanned=True), models.credential_exposure_note()],
            json.dumps(models.could_not_read(["/a", "/b c"]).to_dict()), json.dumps(models.could_not_read([]).to_dict()),
            json.dumps(models.could_not_read(["/a\udcff\u00e9"]).to_dict()),
            json.dumps(outcome.blocked_issue("x", "E: /\udc80.", certifies_surface=True).to_dict()),
            json.dumps(outcome.blocked_issue("editors", "Why.", certifies_surface=True).to_dict()),
            json.dumps(outcome.blocked_issue("remote", "Why.", certifies_surface=False).to_dict()),
        ])

    def test_running_a_probe_matches_main(self):
        checks = [{"issues": []}, {"issues": [issue("x")]}, {"issues": [issue("x"), issue("y", "unknown")]},
                  {"raises": ["OSError", "disk gone"]}]
        predicates = [None, {"returns": None}, {"returns": ""}, {"returns": "Half blind."},
                      {"raises": ["PermissionError", "no"]}]
        requests = [{"ask": "run_probe", "label": "editors", "check": check, "predicate": predicate,
                     "certifies": certifies}
                    for check in checks for predicate in predicates for certifies in (False, True)]
        for request, answer in zip(requests, self.ask(requests)):
            with self.subTest(request=request):
                self.assertEqual(answer, self.main_probe(request))

    @staticmethod
    def main_probe(request):
        check, predicate = request["check"], request["predicate"]

        def run():
            if "raises" in check:
                raise raised(check["raises"])
            return [main_issue(i) for i in check["issues"]]

        def ask():
            if "raises" in predicate:
                raise raised(predicate["raises"])
            return predicate["returns"]

        done = outcome.run_probe(request["label"], run, None if predicate is None else ask,
                                 certifies_surface=request["certifies"])
        return json.dumps([done.label, done.state, [i.to_dict() for i in done.issues], done.reason, done.established])

    def test_live_processes_match_main(self):
        shell = {"pid": 40, "argv": ["bash", "-c", "eval $(echo x)"]}
        node = {"pid": 7, "argv": ["/usr/bin/node", "-e", "eval(atob('x'))"]}
        bare = {"pid": 3, "argv": ["weird"]}
        many = [{"pid": 100 + n, "argv": ["python3", "-c", "exec(1)"]} for n in range(10)]
        cases = [
            {"snapshot": {"supported": False, "processes": [], "unreadable": 0}, "holding": []},
            {"snapshot": {"supported": True, "processes": [], "unreadable": 0}, "holding": []},
            {"snapshot": {"supported": True, "processes": [shell, node], "unreadable": 3}, "holding": []},
            {"snapshot": {"supported": True, "processes": [shell, node, bare], "unreadable": 0},
             "holding": [{"at": 1, "code": "eval(atob('x'))", "reason": "decodes and runs code"},
                         {"at": 0, "code": "", "reason": "builds code"}]},
            {"snapshot": {"supported": True, "processes": [bare], "unreadable": 0},
             "holding": [{"at": 0, "code": "é", "reason": "r"}]},
            {"snapshot": {"supported": True, "processes": many, "unreadable": 1},
             "holding": [{"at": n, "code": "exec(1)", "reason": "r"} for n in reversed(range(10))]},
        ]
        requests = [{"ask": "live_processes", "code": "eval(atob('x'))", **case} for case in cases]
        for request, answer in zip(requests, self.ask(requests)):
            with self.subTest(case=request):
                self.assertEqual(answer, self.main_live(request))

    @staticmethod
    def main_live(request):
        given = request["snapshot"]
        procs = [procsnap.Process(p["pid"], tuple(p["argv"])) for p in given["processes"]]
        snap = procsnap.Snapshot(procs, given["unreadable"], given["supported"])
        holding = [LiveCode(procs[h["at"]], h["code"], h["reason"]) for h in request["holding"]]
        with mock.patch.object(process, "_snapshot", return_value=snap), \
                mock.patch.object(process, "live_code_processes", return_value=holding):
            issues = [i.to_dict() for i in process.check_live_processes()]
        return json.dumps([issues, snap.scope_note(), fingerprint(request["code"])])

    @unittest.skipUnless(os.name == "posix", "reads a running process's arguments on Unix")
    def test_arguments_that_are_not_utf8_read_and_fingerprint_as_main_does(self):
        odd = [b"\xff", b"\xe2\x82", b"\xf0\x80\x80", b"\xed\xa0\x80", b"\xc0\xaf", b"ok\x80tail\xf4\x90"]
        child = subprocess.Popen([sys.executable.encode(), b"-c", b"import time; time.sleep(60)", *odd])
        self.addCleanup(lambda: (child.kill(), child.wait()))
        listed = next(p for p in procsnap.snapshot().processes if p.pid == child.pid)
        self.assertEqual(len(listed.argv), 3 + len(odd))
        snap = procsnap.Snapshot([listed])
        with mock.patch.object(process, "_snapshot", return_value=snap), \
                mock.patch.object(process, "live_code_processes", return_value=[LiveCode(listed, listed.argv[-1], "r")]):
            issues = [i.to_dict() for i in process.check_live_processes()]
        main = json.dumps([list(listed.argv), [fingerprint(arg) for arg in listed.argv], issues])
        self.assertEqual(self.ask([{"ask": "running_process", "pid": child.pid}]), [main])

    def test_the_document_matches_main_byte_for_byte(self):
        notes = ["", "3 of 9 running processes did not yield their arguments (processes of other users)",
                 "process arguments cannot be read on Windows — none",
                 "\u00dftraSSE \u01c6EMAL \ufb01NAL \u0391\u03a3 \u0130STANBUL \u0149 \u1fb3\u03a3' a\u03a3b",
                 "\u03a3 alone", "\u01c6", "\u0130"]
        requests = [{"ask": "document", "outcomes": outcomes, "processes_note": note}
                    for outcomes in outcomes_cases() for note in notes]
        for request, answer in zip(requests, self.ask(requests)):
            with self.subTest(request=request):
                self.assertEqual(answer, self.main_document(request))

    @staticmethod
    def main_document(request):
        outcomes = [main_outcome(o) for o in request["outcomes"]]
        issues = [i for o in outcomes for i in o.issues]
        with mock.patch.object(document, "live_process_scope_note", return_value=request["processes_note"]):
            return {
                "document": json.dumps(versioned("audit", document.as_document(outcomes)), indent=2),
                "sentence": document.rotation_sentence(issues),
                "groups": json.dumps([[i.to_dict() for i in group] for group in document.finding_groups(issues)]),
                "scope_notes": document.scope_notes(issues),
            }

    def test_a_shown_field_matches_main(self):
        texts = ["plain", "  padded\n", "a b\x00c", "x" * 3999, "x" * 4000, "y" * 5000, "::set-output ##[e]", "a\udc80b", "\udcff" * 4000]
        self.assertEqual(self.ask([{"ask": "shown", "text": t} for t in texts]), [document.shown(t) for t in texts])


if __name__ == "__main__":
    unittest.main()
