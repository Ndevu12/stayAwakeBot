"""The Rust `saw discard --pr` lists a repository's fix branches over the same transports, in the same
order, as main does, and sends GitHub the same requests main does to close the pull requests they
head, for the same branches, GitHub answers and token: method, address, the headers that matter and
the exact body, and it says the same line. When GitHub gives no list, main says "no open PR" and the Rust says GitHub gave none."""
import io
import subprocess
import urllib.error
from unittest import mock

from stayawake.bots.security.pr import discard as pr_discard
from stayawake.lib.adapters import github_api
from stayawake.lib.git import auth as git_auth
from stayawake.lib.git import remote as git_remote
from tests.support.rust_probe import ProbeCase
from tests.test_rust_fix_pull_request import _Answer, _comparable

SLUG, TOKEN = "your-org/your-repo", "fake-token-for-tests"
HEADS = ["security/auto-clean", "security/auto-clean-main"]


def _main_requests(case: dict) -> dict:
    sent, answers = [], list(case["answers"])

    def urlopen(request, timeout=None, context=None):
        sent.append({"method": request.get_method(), "url": request.full_url,
                     "headers": sorted([name.lower(), value] for name, value in request.header_items()),
                     "body": request.data.decode() if request.data is not None else None})
        status, body = answers.pop(0) if answers else (404, "{}")
        if status >= 300:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(body.encode()))
        return _Answer(body, {})

    with mock.patch.object(github_api.urllib.request, "urlopen", urlopen), \
            mock.patch.object(pr_discard, "_listed_on_github", lambda _slug, _token: case["heads"]):
        result = pr_discard.discard_remote_pr(case["slug"], case["token"])
    return {"requests": sent, "result": result}


def _main_listing(case: dict) -> dict:
    tried = []

    def ls_remote(url, args, env=None):
        transport = "ssh" if url.startswith("git@github.com:") else "https"
        tried.append(transport)
        reached = transport in case["reaching"]
        return subprocess.CompletedProcess([], 0 if reached else 128, case["listed"] if reached else "", "")

    git_auth._transport.clear()
    with mock.patch.object(git_remote, "ls_remote", ls_remote):
        listed = [pr_discard._listed_on_github(case["slug"], case["token"]) for _ in range(case.get("times", 1))]
    return {"tried": tried, "listed": listed}


LISTED = "1111111111111111111111111111111111111111\trefs/heads/security/auto-clean-main\n2222222222222222222222222222222222222222\trefs/heads/security/auto-clean\n"


def _cases() -> list:
    base = {"slug": SLUG, "token": TOKEN, "heads": HEADS}
    return [
        {**base, "answers": [[200, '[{"number": 3}]'], [200, '{"number": 3, "state": "closed"}'], [200, '[{"number": 5}]'], [200, '{"number": 5}']]},
        {**base, "answers": [[200, '[{"number": 3}]'], [403, '{"message": "Resource not accessible by integration"}'], [200, "[]"]]},
        {**base, "answers": [[200, "[]"], [200, "[]"]]},
        {**base, "answers": [[401, "{}"], [500, "{}"]]},
        {**base, "answers": [[200, '[{"number": 3}]'], [200, "{}"], [200, "[]"]]},
        {**base, "heads": [], "answers": []},
        {**base, "heads": None, "answers": []},
        {**base, "token": None, "heads": HEADS[:1], "answers": [[200, '[{"number": 8}]'], [200, '{"number": 8}']]},
    ]


def _listings() -> list:
    base = {"slug": SLUG, "token": TOKEN, "listed": LISTED}
    return [
        {**base, "reaching": ["https", "ssh"]},
        {**base, "reaching": ["ssh"], "times": 2},
        {**base, "reaching": ["ssh"], "token": None},
        {**base, "reaching": []},
        {**base, "reaching": ["https"], "listed": ""},
    ]


class DiscardListingAsMains(ProbeCase):
    package = "saw-git"
    example = "github_branches_probe"

    def test_each_transport_tried_and_branch_listed_matches_mains(self):
        cases = _listings()
        answers = self.probe(cases)
        self.assertEqual(len(answers), len(cases))
        for case, rust in zip(cases, answers):
            with self.subTest(reaching=case["reaching"], times=case.get("times", 1)):
                self.assertEqual(rust, _main_listing(case))


class DiscardPullRequestAsMains(ProbeCase):
    package = "saw-act"
    example = "discard_probe"

    def test_each_request_sent_matches_mains(self):
        cases = _cases()
        answers = self.probe(cases)
        self.assertEqual(len(answers), len(cases))
        for case, rust in zip(cases, answers):
            with self.subTest(answers=case["answers"], heads=case["heads"]):
                main = _main_requests(case)
                if [status for status, _ in case["answers"]] == [401, 500]:
                    self.assertEqual(main["result"], f"{SLUG}: no open 'security/auto-clean' PR")
                    main["result"] = f"{SLUG}: could not check for an open PR of {', '.join(HEADS)}; check your connection and sign-in, then run this again"
                self.assertEqual(_comparable(rust), _comparable(main))
