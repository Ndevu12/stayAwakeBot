"""The Rust `saw discard --pr` sends GitHub the same requests main does to close the pull requests a
repository's fix branches head, for the same branches, GitHub answers and token: method, address, the
headers that matter and the exact body, and it says the same line."""
import io
import urllib.error
from unittest import mock

from stayawake.bots.security.pr import discard as pr_discard
from stayawake.lib.adapters import github_api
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


class DiscardPullRequestAsMains(ProbeCase):
    package = "saw-act"
    example = "discard_probe"

    def test_each_request_sent_matches_mains(self):
        cases = _cases()
        answers = self.probe(cases)
        self.assertEqual(len(answers), len(cases))
        for case, rust in zip(cases, answers):
            with self.subTest(answers=case["answers"], heads=case["heads"]):
                self.assertEqual(_comparable(rust), _comparable(_main_requests(case)))
