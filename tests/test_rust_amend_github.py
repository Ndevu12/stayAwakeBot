"""The Rust `saw fix amend` asks GitHub what main asks before replacing past commits, for the same
answers and token: whether the credential may rewrite the repository, what protects a branch, how
many forks it has and which signing keys its account holds."""
import io
import json
import urllib.error
from unittest import mock

from stayawake.bots.security.pr import amend
from stayawake.lib.adapters import github_api
from stayawake.lib.git import authority
from tests.support.rust_probe import ProbeCase

SLUG, TOKEN = "your-org/your-repo", "fake-token-for-tests"
ME = [200, json.dumps({"login": "your-user"})]


def _repository(**fields) -> list:
    return [200, json.dumps({"owner": {"login": "your-org"}, **fields})]


class _Answer:
    """One scripted answer, read as urllib's response is."""

    def __init__(self, body: str):
        self._body = body.encode()
        self.headers = {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _main(case: dict) -> dict:
    sent, answers = [], list(case["answers"])

    def urlopen(request, timeout=None, context=None):
        sent.append({"method": request.get_method(), "url": request.full_url,
                     "headers": sorted([name.lower(), value] for name, value in request.header_items())})
        status, body = answers.pop(0) if answers else (404, "{}")
        if status >= 300:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(body.encode()))
        return _Answer(body)

    with mock.patch.object(github_api.urllib.request, "urlopen", urlopen), \
            mock.patch.object(github_api.time, "sleep", lambda _s: None):
        if case["ask"] == "authority":
            found = authority.may_rewrite(case["slug"], case["token"], identity_fallback=case.get("fallback"))
            result = [found.permitted, found.reason, found.detail, found.login, found.owner, found.conclusive]
        elif case["ask"] == "protection":
            found = authority.ref_protection(case["slug"], case["branch"], case["token"])
            result = [found.protected, found.requires_signed_commits, found.allows_force_push, found.reason, found.detail]
        elif case["ask"] == "forks":
            result = authority.fork_count(case["slug"], case["token"])
        else:
            result = amend._signing_keys_on_github(case["token"])
    return {"requests": sent, "result": result}


def _cases() -> list[dict]:
    asked = {"ask": "authority", "slug": SLUG, "token": TOKEN}
    protection = {"ask": "protection", "slug": SLUG, "token": TOKEN, "branch": "main"}
    return [
        {**asked, "answers": [_repository(permissions={"admin": False}), [200, json.dumps({"login": "Your-Org"})]]},
        {**asked, "answers": [_repository(permissions={"admin": True, "push": True}), ME]},
        {**asked, "answers": [_repository(permissions={"admin": False, "push": True}), ME]},
        {**asked, "answers": [_repository(permissions={"pull": True}), ME]},
        {**asked, "answers": [_repository(), ME]},
        {**asked, "answers": [_repository(permissions={"admin": False}), [403, "{}"]]},
        {**asked, "fallback": "operator-token", "answers": [_repository(permissions={"admin": False}), [403, "{}"],
                                                             _repository(permissions={"admin": False}), [200, json.dumps({"login": "your-org"})]]},
        {**asked, "answers": [[404, "{}"]]},
        {**asked, "answers": [[200, "[]"]]},
        {**asked, "token": None, "answers": []},
        {**asked, "slug": "your-org", "answers": []},
        {**protection, "answers": [[200, json.dumps({"protected": False})]]},
        {**protection, "answers": [[200, json.dumps({"protected": True})], [200, json.dumps({"allow_force_pushes": {"enabled": True}, "required_signatures": {"enabled": True}})]]},
        {**protection, "answers": [[200, json.dumps({"protected": True})], [200, json.dumps({"lock_branch": {"enabled": True}})]]},
        {**protection, "answers": [[200, json.dumps({"protected": True})], [403, "{}"]]},
        {**protection, "branch": "feature/a?b", "answers": [[401, "{}"]]},
        {**protection, "answers": [[200, json.dumps({})]]},
        {"ask": "forks", "slug": SLUG, "token": TOKEN, "answers": [_repository(forks_count=3)]},
        {"ask": "forks", "slug": SLUG, "token": TOKEN, "answers": [_repository(forks_count=True)]},
        {"ask": "forks", "slug": SLUG, "token": TOKEN, "answers": [[404, "{}"]]},
        {"ask": "keys", "token": TOKEN, "answers": [ME, [200, json.dumps([{"key": "ssh-ed25519 AAAA one"}, {"id": 2}, "odd"])]]},
        {"ask": "keys", "token": TOKEN, "answers": [ME, [403, "{}"]]},
        {"ask": "keys", "token": TOKEN, "answers": [[403, "{}"]]},
        {"ask": "keys", "token": None, "answers": []},
    ]


def _comparable(answer: dict) -> dict:
    for request in answer["requests"]:
        request["headers"] = sorted(request["headers"])
    return answer


class AmendGithubAsMains(ProbeCase):
    package = "saw-platform"
    example = "rewrite_authority_probe"

    def test_each_request_and_answer_matches_mains(self):
        cases = _cases()
        for case, rust in zip(cases, self.probe(cases)):
            with self.subTest(case=case):
                self.assertEqual(_comparable(rust), _comparable(_main(case)))
