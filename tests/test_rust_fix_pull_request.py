"""The Rust `saw fix --pr` sends GitHub the same requests main does, for the same repository, push
outcome, GitHub answers and token: method, address, the headers that matter and the exact body."""
import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from stayawake.bots.security import remediator
from stayawake.bots.security.pr import fix as pr_fix
from stayawake.core import proposal
from stayawake.lib import github_app
from stayawake.lib.adapters import github_api
from stayawake.lib.git.write.push import PushResult
from tests.support.rust_probe import ProbeCase

SLUG, BRANCH, TOKEN = "your-org/your-repo", "security/auto-clean", "fake-token-for-tests"
ISSUE = {"title": "security: manual review — your-repo", "body": "Findings ✓ need a person", "label": "stayawake-security"}
OPENED = [201, json.dumps({"number": 7, "html_url": "https://github.com/your-org/your-repo/pull/7"})]
USER = json.dumps({"login": "your-user"})
REFUSED = "! [rejected] security/auto-clean -> security/auto-clean (non-fast-forward)"


class _Answer:
    """One scripted answer, read as urllib's response is."""

    def __init__(self, body: str, headers: dict):
        self._body = body.encode()
        self.headers = headers

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _main_app_tokens(case: dict) -> list:
    for state in (github_app._cache, github_app._owner_installation, github_app._token_perms):
        state.clear()
    minted = []
    with mock.patch.object(github_app, "_app_id", lambda: "12345"), mock.patch.object(github_app, "_private_key", lambda: "fake-pem"), \
            mock.patch.object(github_app, "_build_jwt", lambda *_: "app.jwt.signed"), mock.patch.object(github_app, "load_config", lambda: None), \
            mock.patch.object(github_app.time, "time", lambda: case["now"]):
        for slug in case["repos"]:
            try:
                minted.append(github_app.installation_token(slug))
            except github_app.GithubAppError as error:
                minted.append({"error": str(error)})
    return minted


def _main_requests(case: dict, work: Path) -> dict:
    sent, answers = [], list(case["answers"])

    def urlopen(request, timeout=None, context=None):
        sent.append({"method": request.get_method(), "url": request.full_url,
                     "headers": sorted([name.lower(), value] for name, value in request.header_items()),
                     "body": request.data.decode() if request.data is not None else None})
        status, body, *headers = answers.pop(0) if answers else (404, "{}")
        if status >= 300:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(body.encode()))
        return _Answer(body, headers[0] if headers else {})

    pushes, pushed_to = list(case.get("pushes", [])), []

    def push(_repo, slug, _branch, _token):
        pushed_to.append(slug)
        said = pushes.pop(0) if pushes else None
        return PushResult(said is None, said or "")

    issue = proposal.IssueSpec(**case["issue"]) if case.get("issue") else None
    owner, name = case["slug"].split("/", 1)
    with mock.patch.object(github_api.urllib.request, "urlopen", urlopen), \
            mock.patch.object(proposal.gitutil, "push_branch_result", push), \
            mock.patch.object(proposal.gitutil, "format_patch", lambda *_: case.get("patch")), \
            mock.patch.object(proposal.time, "sleep", lambda _s: None):
        if case["ask"] == "app_tokens":
            result = _main_app_tokens(case)
        elif case["ask"] == "preflight":
            result = remediator._preflight(case["token"])
        elif case["ask"] == "issue":
            result = proposal.file_dedup_issue(owner, name, issue, case["token"])
        else:
            res = proposal.submit_change_pr(work, case["slug"], case["base"], branch=case["branch"], title=case["title"], body=case["body"],
                                            token=case["token"], issue=issue, patches_dir=Path(case["patches_dir"]))
            if res.number is not None and res.kind in ("pr", "fork-pr"):
                pr_fix._reconcile_partial_label(owner, name, res.number, case.get("partial", False), case["token"])
            result = {"kind": res.kind, "number": res.number, "url": res.url, "fork_slug": res.fork_slug, "issue_note": res.issue_note,
                      "push_reason": res.push_reason, "pr_reason": res.pr_reason, "patch_saved": res.patch_path is not None}
    return {"requests": sent, "pushed_to": pushed_to, "result": result}


def _cases(work: Path) -> list[dict]:
    base = {"ask": "submit", "slug": SLUG, "base": "main", "branch": BRANCH, "token": TOKEN, "issue": ISSUE,
            "title": "security: PARTIAL auto-remediation — manual review required", "body": "**⚠ PARTIAL** — “quoted” body\nline two",
            "patch": "From 0123 Mon Sep 17 00:00:00 2001\n", "patches_dir": str(work / "patches")}
    return [
        {**base, "answers": [[200, "[]"], OPENED, [200, "[]"]], "partial": True},
        {**base, "answers": [[200, "[]"], OPENED, [200, "[]"]], "partial": False},
        {**base, "answers": [[200, json.dumps([{"number": 3, "html_url": "u"}])], [200, "{}"], [200, "[]"]]},
        {**base, "answers": [[200, "[]"], [403, json.dumps({"message": "GitHub Actions is not permitted to create or approve pull requests."})]]},
        {**base, "answers": [[200, "[]"], [422, json.dumps({"message": "Validation Failed"})]]},
        {**base, "pushes": [REFUSED], "answers": [[200, "[]"], [201, json.dumps({"number": 9, "html_url": "i"})]]},
        {**base, "pushes": ["remote: Permission to your-org/your-repo.git denied to someone."],
         "answers": [[200, json.dumps({"login": "someone"})], [202, json.dumps({"full_name": "someone/your-repo"})],
                     [404, "{}"], [200, json.dumps({"full_name": "someone/your-repo"})], [200, "[]"], OPENED, [200, "[]"]]},
        {**base, "pushes": ["remote: Permission denied", "fatal: unable to access: Could not resolve host: github.com"],
         "answers": [[200, json.dumps({"login": "someone"})], [202, json.dumps({"full_name": "someone/your-repo"})],
                     [200, "{}"], [200, json.dumps([{"number": 2}])]], "patch": None},
        {**base, "pushes": ["remote: Permission denied"], "answers": [[200, json.dumps({"login": "Your-Org"})], [200, "[]"], [403, "{}"]]},
        {**base, "ask": "issue", "answers": [[200, json.dumps([{"number": 4, "pull_request": {}}, {"number": 5}])]]},
        {**base, "ask": "issue", "answers": [[200, "[]"], [201, json.dumps({"number": 6, "html_url": "https://github.com/your-org/your-repo/issues/6"})]]},
        {**base, "ask": "issue", "token": None, "answers": [[401, "{}"], [401, "{}"]]},
        {**base, "ask": "preflight", "answers": [[200, USER], [200, "{}", {"X-OAuth-Scopes": "repo, workflow"}], [200, USER]]},
        {**base, "ask": "preflight", "answers": [[200, USER], [200, "{}", {"X-OAuth-Scopes": "read:org"}], [200, USER]]},
        {**base, "ask": "preflight", "answers": [[200, USER], [200, "{}", {"X-OAuth-Scopes": "public_repo"}], [200, "[]"]]},
        {**base, "ask": "preflight", "answers": [[200, USER], [200, "{}"], [200, USER]]},
        {**base, "ask": "preflight", "answers": [[401, "{}"], [401, "{}"], [401, "{}"], [401, "{}"]]},
        {**base, "ask": "app_tokens", "now": 1767225600, "repos": ["your-org/one", "your-org/two", "other-org/three", "other-org/four", "gone-org/five"],
         "answers": [[200, json.dumps({"id": 7, "repository_selection": "all"})], [201, json.dumps({"token": "t-7", "expires_at": "2026-01-01T01:00:00Z"})],
                     [200, json.dumps({"id": 8, "repository_selection": "selected"})], [201, json.dumps({"token": "t-8"})],
                     [200, json.dumps({"id": 8, "repository_selection": "selected"})], [404, "{}"]]},
        {**base, "ask": "app_tokens", "now": 1767229150, "repos": ["your-org/one", "your-org/two"],
         "answers": [[200, json.dumps({"id": 7, "repository_selection": "all"})], [201, json.dumps({"token": "t-7", "expires_at": "2026-01-01T01:00:00Z"})],
                     [201, json.dumps({"token": "t-7b", "expires_at": "2026-01-01T02:00:00Z"})]]},
    ]


def _comparable(answer: dict) -> dict:
    """Leave out the request's timeout and order each request's headers."""
    for request in answer["requests"]:
        request["headers"] = sorted([name, "Bearer <app jwt>" if name == "authorization" and value.count(".") == 2 else value]
                                    for name, value in request["headers"])
    return answer


class FixPullRequestAsMains(ProbeCase):
    package = "saw-act"
    example = "pull_request_probe"

    def test_each_request_sent_matches_mains(self):
        cases = _cases(self.work)
        for case, rust in zip(cases, self.probe(cases)):
            with self.subTest(answers=case["answers"], pushes=case.get("pushes")):
                self.assertEqual(_comparable(rust), _comparable(_main_requests(case, self.work)))
