"""The Rust `saw guard check` and `saw guard drift` answer as main's do on the same repositories: the same
terminal report, drift JSON, exit status and GitHub requests, with GitHub answered from one script and the
sign-in given on both sides. Main's warning emoji is the render kit's warning icon in the rebuild."""
import base64
import contextlib
import http
import io
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
import urllib.error
import warnings
from unittest import mock

from stayawake.cli import dispatch
from stayawake.lib import auth
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import CASE_VARIABLES, environment

API = "https://api.github.com"
TOKEN = "-".join(["fake", "token", "for", "tests"])
LATEST_SHA = "a" * 40
OLD_SHA = "b" * 40
RELEASES = {
    f"GET {API}/repos/Ndevu12/SAW_GUARD/releases/latest": {"status": 200, "body": json.dumps({"tag_name": "v1.4.0"})},
    f"GET {API}/repos/Ndevu12/SAW_GUARD/commits/refs/tags/v1.4.0": {"status": 200, "body": json.dumps({"sha": LATEST_SHA})},
    f"GET {API}/repos/Ndevu12/stayAwakeBot/releases/latest": {"status": 200, "body": json.dumps({"tag_name": "v0.21.0"})},
}


def workflow(uses: str, with_block: str = "", permissions: str = "", on: str = "pull_request", steps: str = "") -> str:
    """A workflow with one job whose step uses `uses`."""
    step = steps or f"      - uses: {uses}\n" + (f"        with:\n" + "".join(f"          {line}\n" for line in with_block.splitlines()) if with_block else "")
    return f"on: {on}\njobs:\n  scan:\n    name: Worm scan\n    runs-on: ubuntu-latest\n{permissions}    steps:\n{step}"


READ_ONLY = "    permissions:\n      contents: read\n"
GATES = {
    "healthy": workflow(f"Ndevu12/SAW_GUARD@{LATEST_SHA}", "pr-comment: true\nversion: 0.21.0", READ_ONLY),
    "behind": workflow(f"Ndevu12/SAW_GUARD@{OLD_SHA}", "upload-sarif: true\nversion: '0.20.1'", READ_ONLY),
    "tag": workflow("Ndevu12/SAW_GUARD@v1.4.0"),
    "floating": workflow("Ndevu12/SAW_GUARD@main", "fail-on: never\ncomment: true", READ_ONLY.replace("read", "write")),
    "runtime": workflow(f"Ndevu12/SAW_GUARD@{LATEST_SHA}", "pr-comment: ${{ inputs.c }}\nversion: 0.9.9", READ_ONLY),
    "saw-run": workflow("", steps="      - run: |\n          # saw scan . is documented here\n          npx saw scan .\n"),
    "local-action": workflow("./.github/actions/scan"),
    "commented-run": workflow("", steps="      - run: echo hi # saw scan .\n"),
    "malformed": "on: [push\njobs:\n",
}
LEFT_UNFINISHED = re.compile(r", \d+ (?:issue\(s\) not filed|not compared with the latest release)")
SAW_VERSION = re.compile(r"\n +\S+ saw version (?:behind|not compared)  \u2014 [^\n]*")
NEXT_STEP = re.compile(r"\n(?:GitHub's release list could not be read\.|To file an issue for a repository whose GitHub name|For an issue that could not be filed,) [^\n]*")
OWN_LINE = re.compile(r"\n[^\n]*(?:Run `saw guard setup` to update it\.| unreadable YAML| another step| not known to be required)[^\n]*")
MOVING_REF_UNREAD = re.compile(r"(floating ref  [^\n]*\n +\S+ )freshness unknown  \u2014 couldn't reach the SAW Guard releases API")
MOVING_ALIAS = "moving alias  \u2014 a moving alias \u2014 tracks its line automatically; pin a SHA for reproducibility"
UNREACHED = re.compile(r"(?: \u2014 |(?<=\"detail\": \"))couldn't reach the [A-Za-z ]+ releases API")
UNOPENED = "GitHub API error: 404 \n"
LOCAL_ACTION = "runs:\n  using: composite\n  steps:\n    - run: pip install stayawakebot\n      shell: bash\n"


class _Answer(io.BytesIO):
    """A successful answer main's adapters read."""


def comparable(requests: list) -> list:
    """Requests with header names in lower case, sorted, and the token hidden."""
    return [{"method": r["method"], "url": r["url"], "body": r["body"],
             "headers": sorted([name.lower(), value.replace(TOKEN, "<token>")] for name, value in r["headers"])}
            for r in requests]


def saw_release_read_once(requests: list) -> list:
    """The requests with the saw release's kept only once: main reads it for each repository."""
    scanner = next(address for address in RELEASES if "stayAwakeBot" in address).removeprefix("GET ")
    first = next((at for at, request in enumerate(requests) if request["url"] == scanner), None)
    return [request for at, request in enumerate(requests) if request["url"] != scanner or at == first]


def as_github_answers_it(url: str) -> str:
    """Main's release lookup in the form GitHub answers: it refuses main's `commits/tags/<tag>`."""
    return url.replace("/commits/tags/", "/commits/refs/tags/")


class Recorder:
    """Stands in for `urllib.request.urlopen`: keeps each request and answers it by its method and address."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []

    def __call__(self, request, timeout=None, context=None):
        body = request.data.decode("utf-8") if request.data is not None else None
        url = as_github_answers_it(request.full_url)
        self.requests.append({"method": request.get_method(), "url": url, "headers": request.header_items(), "body": body})
        answer = self.answers.get(f"{request.get_method()} {url}", {"status": 404, "body": ""})
        status, raw = answer.get("status", 200), answer.get("body", "").encode("utf-8")
        if 200 <= status < 300:
            return _Answer(raw)
        raise urllib.error.HTTPError(request.full_url, status, http.HTTPStatus(status).phrase, {}, io.BytesIO(raw))


def with_the_kits_icon(text: str) -> str:
    """Main's text with the render kit's warning icon in place of its warning emoji."""
    return text.replace("\u26a0\ufe0f", "\u26a0")


def acting_with(acting):
    """Answer main's `act_token` from a script: a repository's own token, or why none reaches it."""
    def act(base, _source, slug, **_):
        found = acting.get(slug, base)
        return (None, found["refused"]) if isinstance(found, dict) else (found, None)
    return act


def file_answer(text: str) -> dict:
    """A contents answer holding a file's text."""
    return {"status": 200, "body": json.dumps({"encoding": "base64", "content": base64.b64encode(text.encode()).decode()})}


def remote_repository(slug: str, workflows: dict) -> dict:
    """Script a GitHub repository holding workflows."""
    listing = [{"type": "file", "name": name, "path": f".github/workflows/{name}"} for name in workflows]
    answers = {f"GET {API}/repos/{slug}/contents/.github/workflows": {"status": 200, "body": json.dumps(listing)}}
    for name, text in workflows.items():
        answers[f"GET {API}/repos/{slug}/contents/.github/workflows/{name}"] = file_answer(text)
    return answers


def repositories_page(*repositories) -> dict:
    """Script one page of a repository listing: each `owner/name`, or `(owner/name, fork)`."""
    named = [repository if isinstance(repository, tuple) else (repository, False) for repository in repositories]
    return {"status": 200, "body": json.dumps([{"full_name": name, "fork": fork, "archived": False} for name, fork in named])}


def issues(slug: str, label: str, found: list) -> dict:
    """Script the open issues carrying a label."""
    return {f"GET {API}/repos/{slug}/issues?state=open&per_page=100&labels={label}": {"status": 200, "body": json.dumps(found)}}


NO_ISSUES = {address: answer for name in ("absent", "app", "behind", "ci", "floating", "gone", "healthy", "named", "nul", "tag", "web")
             for label in ("saw-guard-drift", "worm-guard-drift") for address, answer in issues(f"acme/{name}", label, []).items()}


def any_order(text: str) -> list:
    """A concurrent sweep's report as its repositories' blocks in a fixed order, the count each line carries left out."""
    lines = text.split("\n")
    closing = next(at for at, line in enumerate(lines) if line.startswith("Checked ")) - 1
    blocks, current = [], []
    for line in lines[:closing]:
        if re.match(r"^  \[\d+/\d+\] ", line):
            blocks.append(current)
            current = []
        current.append(re.sub(r"^  \[\d+/(\d+)\] ", r"  [?/\1] ", line))
    blocks.append(current)
    return [blocks[0], *sorted(blocks[1:]), lines[closing:]]


def notices_lead_their_results(text: str, names) -> bool:
    """Whether each repository's notice comes before the line its result is written under."""
    lines = text.split("\n")
    notice = {name: next(at for at, line in enumerate(lines) if line == f"GitHub API error: 500 {name}") for name in names}
    result = {name: next(at for at, line in enumerate(lines) if re.match(rf"^  \[\d+/\d+\] .*/work/{name}$", line)) for name in names}
    return all(notice[name] < result[name] for name in names)


def counted_lines(text: str) -> list:
    """A concurrent sweep's lines in a fixed order, the count each result line carries left out."""
    return sorted(re.sub(r"^  \[\d+/(\d+)\] ", r"  [?/\1] ", line) for line in text.split("\n"))


@unittest.skipUnless(shutil.which("cargo") and shutil.which("git") and os.name == "posix", "cargo or git is not installed")
class GuardAnswersAsMainDoes(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "guard_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()
        self.work = self.owned(self.root / "work")
        self.work.mkdir()

    def gated(self, name: str, gate: str, origin: str | None = None):
        """A repository under the work folder whose workflow is one of the gates."""
        repo = self.new_repo(f"work/{name}")
        self.write(repo, ".github/workflows/scan.yml", GATES[gate])
        if gate == "local-action":
            self.write(repo, ".github/actions/scan/action.yml", LOCAL_ACTION)
        if origin:
            self.git(repo, "remote", "add", "origin", f"https://github.com/{origin}.git")
        return repo

    def variables(self, extra=None) -> dict:
        """The environment both sides run in."""
        base = {**environment_for(self.home), "TMPDIR": str(self.root), "GITHUB_TOKEN": "", "GITHUB_REPOSITORY": ""}
        return environment(base, extra or {})

    def mains(self, argv, folder, variables, answers, token, source, acting=None) -> dict:
        recorder, out, err = Recorder(answers), io.StringIO(), io.StringIO()
        here = os.getcwd()
        os.chdir(folder)
        try:
            with mock.patch.dict(os.environ, variables, clear=True), mock.patch("urllib.request.urlopen", recorder), \
                    mock.patch.object(auth, "resolve_token", lambda *a, **k: (token, source)), \
                    mock.patch.object(auth, "act_token", acting_with(acting or {})), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                status = dispatch.main(["guard", *argv])
        finally:
            os.chdir(here)
        return {"stdout": with_the_kits_icon(out.getvalue()), "stderr": with_the_kits_icon(err.getvalue()), "status": status,
                "requests": comparable(recorder.requests)}

    def rusts(self, argv, folder, variables, answers, token, source, acting=None) -> dict:
        request = {"argv": ["guard", *argv], "answers": answers, "token": token, "source": source, "acting": acting or {}}
        done = subprocess.run([str(self.probe)], input=json.dumps(request), capture_output=True, text=True, encoding="utf-8",
                              cwd=folder, env={name: value for name, value in os.environ.items() if name not in CASE_VARIABLES} | variables,
                              check=True)
        answer = json.loads(done.stdout)
        streams = {name: bytes.fromhex(answer[name]).decode("utf-8", "surrogateescape") for name in ("stdout", "stderr")}
        return {**answer, **streams, "requests": comparable(answer["requests"])}

    def same(self, argv, folder=None, answers=None, token=None, source=None, extra=None, concurrent=False, unfinished=None, reported="", reworded=(), acting=None) -> dict:
        """Compare main's answer with the Rust one: the status of an `unfinished` run, the error lines only it `reported`, and main's words `reworded`."""
        variables = self.variables(extra)
        scripted = {**RELEASES, **NO_ISSUES, **(answers or {})}
        sides = [run(argv, folder or self.work, variables, scripted, token, source if token else None, acting) for run in (self.mains, self.rusts)]
        sides[0]["requests"] = saw_release_read_once(sides[0]["requests"])
        for stream in ("stdout", "stderr"):
            sides[0][stream] = MOVING_REF_UNREAD.sub(lambda found: found.group(1) + MOVING_ALIAS, sides[0][stream])
            sides[1][stream] = OWN_LINE.sub("", NEXT_STEP.sub("", SAW_VERSION.sub("", sides[1][stream])))
            for mains, own in reworded:
                sides[0][stream] = sides[0][stream].replace(mains, own)
        self.assertIn(reported, sides[1]["stderr"])
        sides[1]["stderr"] = sides[1]["stderr"].replace(reported, "")
        if concurrent:
            for side in sides:
                side["stdout"], side["requests"] = any_order(side["stdout"]), sorted(map(json.dumps, side["requests"]))
        if unfinished is not None:
            self.assertEqual(sides[1].pop("status"), unfinished)
            self.assertIn(sides[0].pop("status"), (0, unfinished))
            self.assertRegex(sides[1]["stdout"] + sides[1]["stderr"], LEFT_UNFINISHED)
            for stream in ("stdout", "stderr"):
                said = LEFT_UNFINISHED.sub("", sides[1][stream])
                sides[1][stream] = UNREACHED.sub("", said) if argv[0] == "drift" else said
                for side in sides:
                    side[stream] = re.sub(r"\d+(?= a verified SHA-pinned)", "N", side[stream])
        self.assertEqual(sides[1], sides[0])
        return sides[0]

    def test_each_kind_of_gate_is_graded_as_main_grades_it(self):
        for gate in GATES:
            with self.subTest(gate=gate):
                repo = self.gated(gate, gate)
                self.same(["check"], folder=repo)

    def test_a_sweep_of_every_repository_counts_them_and_fails_on_an_unhealthy_gate(self):
        for gate in GATES:
            self.gated(gate, gate)
        self.new_repo("work/none")
        checked = self.same(["check", str(self.work), "-j", "1", "--fail"])
        self.assertEqual(checked["status"], 1)
        self.same(["check", "-j", "1"], extra={"CLICOLOR_FORCE": "1"}, folder=self.work / "healthy")
        self.same(["check", str(self.work), "-j", "3"], concurrent=True)
        self.assertEqual(self.same(["check", "--fail"], folder=self.work / "healthy")["status"], 0)

    def test_without_the_release_api_freshness_is_unknown_and_never_clean(self):
        repo = self.gated("healthy", "healthy")
        unreachable = dict.fromkeys(RELEASES, {"status": 500, "body": ""})
        self.assertIn("freshness unknown", self.same(["check", "--fail"], folder=repo, answers=unreachable, unfinished=1)["stdout"])
        self.assertIn("freshness unknown", self.same(["drift"], folder=repo, answers=unreachable, unfinished=2)["stdout"])

    def test_a_folder_without_a_repository_says_so(self):
        empty = self.owned(self.root / "empty")
        empty.mkdir()
        self.same(["check"], folder=empty)
        self.same(["drift", "--json"], folder=empty)
        self.same(["check", "--config", "missing.yml"])

    def test_remote_repositories_are_read_and_their_branch_protection_graded(self):
        slug = "acme/app"
        answers = {**remote_repository(slug, {"scan.yml": GATES["healthy"], "notes.txt": "x"}),
                   f"GET {API}/repos/{slug}/branches/main/protection": {"status": 200, "body": json.dumps(
                       {"required_status_checks": {"contexts": ["Worm scan"]}})}}
        self.same(["check", "--repo", slug], answers=answers, token=TOKEN, source="GH_SECURITY_TOKEN")
        self.same(["check", "--remote", slug, "-b", "release"], answers=answers, token=TOKEN, source="GH_SECURITY_TOKEN")
        self.same(["check", "--repo", slug], answers=answers)
        self.same(["check", "--remote", "acme/none"])
        forbidden = {f"GET {API}/repos/acme/secret/contents/.github/workflows": {"status": 403, "body": "{}"}}
        self.same(["check", "--remote", "acme/secret", "-j", "1"], answers=forbidden, token=TOKEN, source="gh")
        self.assertEqual(self.same(["check", "--remote", "not-a-slug"])["status"], 2)
        self.same(["check", "--remote"])

    def test_drift_opens_refreshes_and_closes_the_tracking_issue(self):
        absent = self.new_repo("work/absent")
        self.git(absent, "remote", "add", "origin", "git@github.com:acme/absent.git")
        opened = {f"POST {API}/repos/acme/absent/issues": {"status": 201, "body": json.dumps({"number": 7})}}
        for argv in (["drift"], ["drift", "--json"]):
            self.same(argv, folder=absent, answers=opened, token=TOKEN, source="gh")
        existing = issues("acme/absent", "saw-guard-drift", [{"title": "SAW Guard protection needs attention", "number": 4},
                                                              {"title": "x", "number": 5, "pull_request": {}}])
        self.same(["drift"], folder=absent, answers={**existing, f"PATCH {API}/repos/acme/absent/issues/4": {"status": 200, "body": "{}"}},
                  token=TOKEN, source="gh")
        refused = self.same(["drift", "--json"], folder=absent, answers={**existing, f"PATCH {API}/repos/acme/absent/issues/4": {"status": 500, "body": "boom"}},
                            token=TOKEN, source="gh")
        self.assertEqual(refused["status"], 2)
        healthy = self.gated("healthy", "healthy", origin="acme/healthy")
        earlier = issues("acme/healthy", "worm-guard-drift", [{"title": "Worm-guard protection needs attention", "number": 9}])
        closing = {**earlier, f"PATCH {API}/repos/acme/healthy/issues/9": {"status": 200, "body": "{}"}}
        self.same(["drift", "--json"], folder=healthy, answers=closing, token=TOKEN, source="gh")
        behind = self.gated("behind", "behind", origin="acme/behind")
        self.same(["drift"], folder=behind, answers={f"POST {API}/repos/acme/behind/issues": {"status": 422, "body": "{}"}}, token=TOKEN, source="gh",
                  reported="GitHub API error: 422 {}\n")

    def test_drift_names_the_repository_it_cannot_file_for_and_reads_the_ci_repository(self):
        for gate in ("tag", "saw-run", "malformed"):
            self.gated(gate, gate)
        self.same(["drift", str(self.work), "-j", "1"], unfinished=2)
        self.same(["drift", str(self.work), "-j", "1", "--json"], extra={"GITHUB_REPOSITORY": "acme/ci", "GITHUB_TOKEN": TOKEN}, reported=UNOPENED)

    def test_remote_drift_needs_a_sign_in(self):
        self.assertEqual(self.same(["drift", "--remote", "acme/app"])["status"], 2)
        answers = {**remote_repository("acme/app", {"scan.yml": GATES["floating"]})}
        self.same(["drift", "--repo", "acme/app", "--json"], answers=answers, token=TOKEN, source="GH_SECURITY_TOKEN")
        self.same(["drift", "--remote", "acme/gone"], token=TOKEN, source="gh", reported=UNOPENED)

    def test_an_issue_number_of_any_type_is_used_as_main_uses_it(self):
        absent = self.new_repo("work/absent")
        self.git(absent, "remote", "add", "origin", "git@github.com:acme/absent.git")
        healthy = self.gated("healthy", "healthy", origin="acme/healthy")
        for number in (0, -3, "12", 4.0, True, False, None, [1, 2], {"n": 1}, ""):
            with self.subTest(number=number):
                for repo, name, argv in ((absent, "absent", ["drift", "--json"]), (healthy, "healthy", ["drift"])):
                    found = issues(f"acme/{name}", "saw-guard-drift", [{"title": "SAW Guard protection needs attention", "number": number}])
                    answered = {f"PATCH {API}/repos/acme/{name}/issues/{number}": {"status": 200, "body": "{}"},
                                f"POST {API}/repos/acme/{name}/issues/{number}/comments": {"status": 201, "body": "{}"},
                                f"POST {API}/repos/acme/{name}/issues": {"status": 201, "body": json.dumps({"number": 3})}}
                    self.same(argv, folder=repo, answers={**found, **answered}, token=TOKEN, source="gh")
                created = {f"POST {API}/repos/acme/absent/issues": {"status": 201, "body": json.dumps({"number": number})}}
                for argv in (["drift"], ["drift", "--json"]):
                    self.same(argv, folder=absent, answers=created, token=TOKEN, source="gh")

    def test_a_release_tag_that_is_not_text_is_graded_as_main_grades_it(self):
        for gate in ("healthy", "tag", "floating"):
            self.gated(gate, gate, origin=f"acme/{gate}")
        for tag in (5, 1.5, True, ["v1.4.0"], {"a": 1}, 0):
            with self.subTest(tag=tag):
                releases = {f"GET {API}/repos/Ndevu12/SAW_GUARD/releases/latest": {"status": 200, "body": json.dumps({"tag_name": tag})},
                            f"GET {API}/repos/Ndevu12/SAW_GUARD/commits/refs/tags/{tag}": {"status": 200, "body": json.dumps({"sha": LATEST_SHA})},
                            f"GET {API}/repos/Ndevu12/stayAwakeBot/releases/latest": {"status": 200, "body": json.dumps({"tag_name": tag})}}
                self.same(["check", str(self.work), "-j", "1"], answers=releases, unfinished=0)
                scanners = f"GET {API}/repos/Ndevu12/stayAwakeBot/releases/latest"
                compared = [self.work / gate for gate in ("tag", "healthy")] if tag == 0 else [self.work]
                self.same(["drift", *map(str, compared), "-j", "1", "--json"], answers={**releases, scanners: RELEASES[scanners]}, unfinished=2 if tag == 0 else None,
                          reported=UNOPENED if tag != 0 else "")

    def test_a_nul_in_a_local_action_path_is_no_gate_and_files_no_issue(self):
        repo = self.new_repo("work/nul")
        self.write(repo, ".github/workflows/scan.yml", workflow('"./.github/actions/sc\\0an"'))
        self.write(repo, ".github/actions/scan/action.yml", LOCAL_ACTION)
        self.git(repo, "remote", "add", "origin", "git@github.com:acme/nul.git")
        mains, unread = "check failed \u2014 embedded null byte", "could not be read: file name contained an unexpected NUL byte"
        self.assertIn(unread, self.same(["check"], folder=repo, reworded=[(mains, f".github/actions/sc an/action.yml {unread}")])["stdout"])
        drifted = self.rusts(["drift", "--json"], repo, self.variables(), RELEASES, TOKEN, "gh")
        only = json.loads(drifted["stdout"])["results"][0]
        self.assertEqual((drifted["status"], only["state"], only["issue_action"]), (2, "error", "none"))

    def test_a_concurrent_sweep_writes_each_repository_s_notices_before_its_result(self):
        answers = {}
        for name in ("one", "two", "three"):
            repo = self.new_repo(f"work/{name}")
            self.git(repo, "remote", "add", "origin", f"git@github.com:acme/{name}.git")
            answers.update(issues(f"acme/{name}", "saw-guard-drift", [{"title": "SAW Guard protection needs attention", "number": 4}]))
            answers[f"PATCH {API}/repos/acme/{name}/issues/4"] = {"status": 500, "body": name}
        variables, scripted = self.variables(), {**RELEASES, **answers}
        argv = ["drift", str(self.work), "-j", "3", "--json"]
        names = ("one", "two", "three")
        sides = [run(argv, self.work, variables, scripted, TOKEN, "gh") for run in (self.mains, self.rusts)]
        self.assertEqual([notices_lead_their_results(side["stderr"], names) for side in sides], [True, True])
        self.assertEqual(counted_lines(NEXT_STEP.sub("", sides[1]["stderr"])), counted_lines(sides[0]["stderr"]))
        self.assertEqual(sides[1]["stdout"], sides[0]["stdout"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_workflow_names_that_are_not_utf8_are_kept_as_main_keeps_them(self):
        named = self.new_repo("work/named")
        for name, gate in ((b"a\xfe.yml", "floating"), (b"a\xff.yml", "healthy"), ("a�.yml".encode(), "tag")):
            self.write(named, os.fsdecode(b".github/workflows/" + name), GATES[gate])
        self.git(named, "remote", "add", "origin", "git@github.com:acme/named.git")
        running = self.new_repo("work/running")
        self.write(running, os.fsdecode(b".github/workflows/r\xff.yml"), GATES["saw-run"])
        behind = self.new_repo("work/behind")
        self.write(behind, os.fsdecode(b".github/workflows/b\xff.yml"), GATES["behind"])
        self.git(behind, "remote", "add", "origin", "git@github.com:acme/behind.git")
        checked = self.same(["check", str(self.work), "-j", "1"])
        self.assertIn(os.fsdecode(b".github/workflows/a\xfe.yml"), checked["stdout"])
        self.assertIn(os.fsdecode(b".github/workflows/r\xff.yml"), checked["stdout"])
        self.same(["check", str(self.work), "-j", "3"], concurrent=True)
        opened = {f"POST {API}/repos/acme/behind/issues": {"status": 201, "body": json.dumps({"number": 2})}}
        self.same(["drift", "--json"], folder=behind, answers=opened, token=TOKEN, source="gh")

    def test_users_organizations_and_your_own_repositories_are_listed_as_main_lists_them(self):
        listed = {f"GET {API}/users/someone/repos?per_page=100&page=1&type=all": repositories_page("someone/app", ("someone/fork", True)),
                  f"GET {API}/orgs/acme/repos?per_page=100&page=1&type=all": repositories_page("acme/app"),
                  f"GET {API}/user/repos?per_page=100&page=1&affiliation=owner": repositories_page("me/own"),
                  **remote_repository("someone/app", {"scan.yml": GATES["healthy"]}), **remote_repository("someone/fork", {"scan.yml": GATES["tag"]}),
                  **remote_repository("acme/app", {"scan.yml": GATES["floating"]}), **remote_repository("me/own", {"scan.yml": GATES["behind"]})}
        configured = self.root / "saw.yml"
        configured.write_text("targets:\n  github:\n    users:\n      - someone\n    include_forks: true\n")
        for argv, token in ((["check", "--user", "someone", "-j", "1"], None), (["check", "--user", "someone", "--org", "acme", "--remote", "x/y", "-j", "1"], TOKEN),
                            (["drift", "--org", "acme", "--json"], TOKEN), (["check", "--remote"], TOKEN),
                            (["check", "--remote", "--config", str(configured), "-j", "1"], TOKEN)):
            with self.subTest(argv=argv, token=token):
                self.same(argv, answers=listed, token=token, source="gh")
        mains, own = (run(["check", "--org", "gone"], self.work, self.variables(), listed, TOKEN, "gh") for run in (self.mains, self.rusts))
        self.assertEqual((mains["status"], own["status"], own["stderr"], own["requests"]), (0, 2, mains["stderr"], mains["requests"]))
        self.assertIn("list of repositories could not be read to its end", own["stdout"])

    def tokens_sent(self, answered: dict) -> dict:
        """The token each repository's requests carried."""
        sent = {}
        for request in answered["requests"]:
            named = re.search(r"/repos/(acme/[a-z]+)/", request["url"])
            if named:
                sent.setdefault(named[1], set()).update(value.split()[-1] for name, value in request["headers"] if name == "authorization")
        return sent

    def test_a_github_app_sign_in_acts_on_each_repository_with_its_own_token(self):
        acting = {"acme/app": "app-installation", "acme/web": "web-installation", "acme/shut": {"refused": "install the App on acme"}}
        answers = {**remote_repository("acme/app", {"scan.yml": GATES["healthy"]}), **remote_repository("acme/web", {"scan.yml": GATES["tag"]})}
        slugs = ["acme/app", "acme/shut", "acme/web"]
        for argv in (["check", "--remote", *slugs, "-j", "1"], ["drift", "--remote", *slugs, "-j", "1"], ["drift", "--remote", *slugs, "-j", "1", "--json"]):
            with self.subTest(argv=argv):
                answered = self.same(argv, answers=answers, token=TOKEN, source="github-app", acting=acting)
                self.assertEqual(self.tokens_sent(answered), {"acme/app": {"app-installation"}, "acme/web": {"web-installation"}})
                self.assertIn("install the App on acme", answered["stdout"] + answered["stderr"])

    def test_a_local_drift_files_with_the_token_of_the_repository_it_came_from(self):
        for name in ("app", "shut"):
            self.gated(name, "saw-run", origin=f"acme/{name}")
        self.gated("alone", "saw-run")
        acting = {"acme/app": "app-installation", "acme/shut": {"refused": "install the App on acme"}}
        opened = {f"POST {API}/repos/acme/app/issues": {"status": 201, "body": json.dumps({"number": 7})}}
        answered = self.same(["drift", str(self.work), "-j", "1"], answers=opened, token=TOKEN, source="github-app", acting=acting)
        self.assertEqual(self.tokens_sent(answered), {"acme/app": {"app-installation"}})
        self.assertEqual(answered["status"], 2)
        self.same(["check", str(self.work), "-j", "1"], token=TOKEN, source="github-app", acting=acting)


if __name__ == "__main__":
    unittest.main()
