"""The Rust `saw scan --alert` sends main's alerts: the same GitHub and Slack requests in the same order, with the
same headers, bodies and timeouts, and the same notes, errors and exit status. Main's requests are caught where its
adapters open them, and both sides are answered from one script. Tokens and webhooks are fake and built at runtime."""
import http
import io
import json
import os
import shutil
import subprocess
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from stayawake.bots.security import alerter
from stayawake.bots.security.models import CONFIRMED, HEURISTIC, RESIDUE, Finding, ScanReport, ScanResult, Severity
from stayawake.bots.security.sinks import IssueSink, SlackSink
from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import NOW, environment, mains_run, reset, rusts_run
from tests.support.scan_report_sides import target_lines_in_any_order

STAMP = "2026-12-15 12:00 UTC"
TOKEN = "-".join(["fake", "token", "for", "tests"])
WEBHOOK = "https://hooks.example.invalid/services/" + "-".join(["fake", "hook"])
REPOSITORY = "your-org/your-repo"
NO_ALERTS = {"GITHUB_TOKEN": "", "GITHUB_REPOSITORY": "", "SLACK_WEBHOOK_URL": ""}
GITHUB = {**NO_ALERTS, "GITHUB_TOKEN": TOKEN, "GITHUB_REPOSITORY": REPOSITORY}
SLACK = {**NO_ALERTS, "SLACK_WEBHOOK_URL": WEBHOOK}
BOTH = {**GITHUB, "SLACK_WEBHOOK_URL": WEBHOOK}


def open_issues(*pairs) -> dict:
    """Script a search answer listing open issues, each a target and its number."""
    items = [{"title": f"[SECURITY] worm indicators in {target}", "number": number} for target, number in pairs]
    return {"status": 200, "body": json.dumps({"total_count": len(items), "items": items})}


class _Answer(io.BytesIO):
    """A successful answer main's adapters read."""


class Recorder:
    """Stands in for `urllib.request.urlopen`: keeps each request and answers it from the script."""

    def __init__(self, answers):
        self.answers, self.requests = list(answers), []

    def __call__(self, request, timeout=None, context=None):
        body = request.data.decode("utf-8") if request.data is not None else None
        self.requests.append({"method": request.get_method(), "url": request.full_url,
                              "headers": [list(pair) for pair in request.header_items()], "body": body,
                              "timeout": timeout})
        answer = self.answers[len(self.requests) - 1] if len(self.requests) <= len(self.answers) else {}
        if "fail" in answer:
            raise urllib.error.URLError(answer["fail"])
        status, raw = answer.get("status", 200), answer.get("body", "").encode("utf-8")
        if 200 <= status < 300:
            return _Answer(raw)
        raise urllib.error.HTTPError(request.full_url, status, http.HTTPStatus(status).phrase, {}, io.BytesIO(raw))


def comparable(requests: list) -> list:
    """Write requests with header names in lower case and the token's value hidden."""
    return [{**request, "headers": [[name.lower(), value.replace(TOKEN, "<token>")] for name, value in request["headers"]]}
            for request in requests]


def finding(signature: str, confidence: str = CONFIRMED, path: str = "src/a.js", line=3,
            severity: Severity = Severity.HIGH) -> Finding:
    return Finding(signature_id=signature, category="c", severity=severity, path=path, description="d", line=line,
                   confidence=confidence)


def result(target: str, findings=(), error=None) -> ScanResult:
    return ScanResult(target=target, source="local", findings=list(findings), error=error)


def rust_result(given: ScanResult) -> dict:
    findings = [{**found.to_dict(), "refs": [], "also_reads": []} for found in given.findings]
    return {"target": given.target, "source": given.source, "findings": findings, "error": given.error}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AlertsAreSentAsMainSendsThem(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.alert_probe = built_example("saw-present", "alert_probe")
        cls.scan_probe = built_example("saw-cli", "scan_probe")

    def mains_alerts(self, results: list, variables: dict, answers: list) -> dict:
        recorder, out, err = Recorder(answers), io.StringIO(), io.StringIO()
        report = ScanReport(generated_at="t", results=results)
        with mock.patch.dict(os.environ, variables), mock.patch("urllib.request.urlopen", recorder), \
                mock.patch.object(alerter, "utc_stamp", lambda: STAMP), redirect_stdout(out), redirect_stderr(err):
            IssueSink().emit(report)
            SlackSink().emit(report)
        return {"stdout": out.getvalue(), "stderr": err.getvalue(), "requests": comparable(recorder.requests)}

    def rusts_alerts(self, results: list, variables: dict, answers: list) -> dict:
        owner, _, name = variables["GITHUB_REPOSITORY"].partition("/")
        request = {"results": [rust_result(given) for given in results], "token": variables["GITHUB_TOKEN"] or None,
                   "repository": [owner, name] if owner and name else None,
                   "webhook": variables["SLACK_WEBHOOK_URL"] or None, "now": NOW, "answers": answers}
        done = subprocess.run([str(self.alert_probe)], input=json.dumps(request), capture_output=True, text=True,
                              encoding="utf-8", check=True)
        answer = json.loads(done.stdout)
        return {**answer, "requests": comparable(answer.get("requests", []))}

    def same(self, results: list, variables: dict, answers=()) -> dict:
        main = self.mains_alerts(results, variables, list(answers))
        self.assertEqual(self.rusts_alerts(results, variables, list(answers)), main)
        return main

    def test_an_infected_target_opens_an_issue_unless_one_is_open(self):
        infected = result("~/app", [finding("sig-a"), finding("sig-b", HEURISTIC, line=None)])
        opened = self.same([infected], GITHUB, [open_issues()])
        self.assertEqual([request["method"] for request in opened["requests"]], ["GET", "POST"])
        left = self.same([infected], GITHUB, [open_issues(("~/app", 4))])
        self.assertEqual(len(left["requests"]), 1)

    def test_a_clean_target_closes_its_open_issue_and_residue_counts_as_clean(self):
        targets = [result("~/clean"), result("~/left", [finding("r", RESIDUE)])]
        closed = self.same(targets, GITHUB, [open_issues(("~/clean", 7), ("~/left", 9))])
        self.assertEqual([request["method"] for request in closed["requests"]], ["GET", "PATCH", "PATCH"])

    def test_slack_gets_the_red_and_the_yellow_summaries(self):
        targets = [result("~/bad", [finding("sig-a", severity=Severity.CRITICAL)]), result("~/odd", [finding("h", HEURISTIC)])]
        posted = self.same(targets, SLACK, [])
        self.assertEqual([request["url"] for request in posted["requests"]], [WEBHOOK, WEBHOOK])
        self.same(targets[:1], SLACK, [])
        self.same(targets[1:], SLACK, [])

    def test_without_a_token_or_repository_the_counts_are_noted_and_nothing_is_sent(self):
        noted = self.same([result("~/bad", [finding("sig-a")]), result("~/odd", [finding("h", HEURISTIC)])], NO_ALERTS)
        self.assertEqual(noted["requests"], [])
        self.same([result("~/bad", [finding("sig-a")])], {**GITHUB, "GITHUB_REPOSITORY": "no-slash"})

    def test_a_target_that_errored_or_did_not_finish_opens_and_closes_nothing(self):
        targets = [result("~/broken", error="could not read"), result("~/late", error="the deadline was reached")]
        sent = self.same(targets, BOTH, [open_issues(("~/broken", 2), ("~/late", 3))])
        self.assertEqual([request["method"] for request in sent["requests"]], ["GET"])

    def test_refused_calls_are_named_as_main_names_them(self):
        targets = [result("~/bad", [finding("sig-a")]), result("~/odd", [finding("h", HEURISTIC)])]
        refused = [{"status": 500, "body": "boom"}, {"status": 422, "body": "{\"message\": \"no\"}"},
                   {"status": 404, "body": "no_service"}, {"status": 403, "body": "invalid_token"}]
        sent = self.same(targets, BOTH, refused)
        self.assertIn("GitHub API error: 500 boom", sent["stderr"])
        self.assertIn("Slack send failed: HTTP Error 404: Not Found", sent["stdout"])

    def test_several_targets_with_many_findings_and_untrusted_names(self):
        many = [finding(f"h{n:02d}", HEURISTIC, path=f"lib/x{n}.js") for n in range(20)]
        many += [finding(f"c{n:02d}", path="we|ird`path", line=0 if n % 2 else n + 1) for n in range(12)]
        targets = [result("~/many", many), result("~/we`ird|name", [finding("sig-a")]), result("~/odd", [finding("h", HEURISTIC)]),
                   result("~/clean"), result("~/fixed"), result("~/broken", error="could not read")]
        sent = self.same(targets, BOTH, [open_issues(("~/many", 1), ("~/fixed", 5))])
        self.assertEqual([request["method"] for request in sent["requests"]], ["GET", "POST", "PATCH", "POST", "POST"])

    def test_a_scan_sends_its_alerts_after_its_report_files_and_keeps_its_status(self):
        clean = write(self.root / "targets" / "clean" / "index.js", "console.log('hello');\n").parent
        infected = samples.write_infected_project(self.root / "targets" / "infected" / "app").parent
        home, out = self.owned(self.root / "home"), self.owned(self.root / "out")
        argv = [str(clean), str(infected), "-d", "reports", "--alert"]
        for variables, answers in ((NO_ALERTS, []), (BOTH, [open_issues((str(clean), 6))])):
            sides = {}
            for side in ("main", "rust"):
                reset(out, home / ".local")
                out.mkdir()
                home.mkdir(exist_ok=True)
                run_in = environment({**environment_for(home), "TMPDIR": str(self.root)}, variables)
                sides[side] = (self.mains_scan(argv, run_in, out, answers) if side == "main"
                               else self.rusts_scan(argv, run_in, out, answers))
                sides[side]["stderr"] = target_lines_in_any_order(sides[side]["stderr"])
            self.assertEqual(sides["rust"], sides["main"])
            self.assertEqual(sides["main"]["status"], 1)
            self.assertIn("Security alerts", sides["main"]["stdout"].splitlines()[-1])
        self.assertEqual([request["method"] for request in sides["main"]["requests"]], ["GET", "POST", "PATCH", "POST"])

    def mains_scan(self, argv: list, variables: dict, folder, answers: list) -> dict:
        from tests.test_rust_advisory_database import with_the_kits_icon
        recorder = Recorder(answers)
        with mock.patch("urllib.request.urlopen", recorder), mock.patch.object(alerter, "utc_stamp", lambda: STAMP):
            answer = mains_run(argv, variables, folder)
        answer["stderr"] = "\n".join(with_the_kits_icon(line) for line in answer["stderr"].split("\n"))
        return {**answer, "requests": comparable(recorder.requests)}

    def rusts_scan(self, argv: list, variables: dict, folder, answers: list) -> dict:
        answer = rusts_run(self.scan_probe, argv, variables, folder, answers)
        return {**answer, "requests": comparable(answer["requests"])}


if __name__ == "__main__":
    unittest.main()
