"""The Rust `saw fix --remote` and `saw discard --remote` pick the same GitHub repositories main does for each
selector and the configured targets, send GitHub the same requests (method, path, body) and say the same
outcome for each repository, against the same scripted GitHub answers and git results."""
import contextlib
import io
import json
import os
import subprocess
import urllib.error
from pathlib import Path
from unittest import mock

from stayawake.bots.security import remediator
from stayawake.bots.security.pr import discard as pr_discard
from stayawake.bots.security.pr.fix_verdict import Grade
from stayawake.lib import auth
from stayawake.lib.adapters import github_api
from stayawake.utils.streaming import Streamer
from tests.support.rust_probe import ProbeCase

TOKEN = "fake-token-for-tests"
USER = json.dumps({"login": "your-user"})
SIGNED_IN = [[200, USER], [200, "{}", {"X-OAuth-Scopes": "repo, workflow"}], [200, USER]]
REFUSED = [[401, "{}"], [401, "{}"], [401, "{}"], [401, "{}"]]
STAND_IN_SSH = "#!/bin/sh\n# Serves the path asked for from this machine; the host is ignored.\neval \"exec git ${2#git-}\"\n"
GITHUB_ADDRESSES = ("https://github.com/", "https://x-access-token@github.com/", "git@github.com:")


def _git(work: Path, folder: Path, *args: str) -> None:
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run(["git", *args], cwd=folder, env=env, check=True, capture_output=True)


def _served(work: Path, case: dict) -> dict:
    """Serve each listed repository from the case's folder with its fix branches, the one deletion is refused for
    checked out, and give the environment git reaches them with."""
    git = case.get("git", {})
    for slug, branches in git.get("listed", {}).items():
        if branches is None:
            continue
        repo = work / "served" / f"{slug}.git"
        repo.mkdir(parents=True)
        _git(work, repo, "init", "-q", "-b", "main")
        (repo / "index.js").write_text("console.log('hello');\n")
        _git(work, repo, "add", "index.js")
        _git(work, repo, "-c", "user.name=T", "-c", "user.email=t@t.test", "commit", "-q", "-m", "files")
        for branch in branches:
            _git(work, repo, "branch", branch)
        for branch in set(branches) & set(git.get("undeletable", [])):
            _git(work, repo, "switch", "-q", branch)
    ssh = work / "stand-in-ssh"
    ssh.write_text(STAND_IN_SSH)
    ssh.chmod(0o755)
    rewrites = "".join(f"\tinsteadOf = {address}\n" for address in GITHUB_ADDRESSES)
    (work / "gitconfig").write_text(f"[url \"ssh://stand-in-host{work / 'served'}/\"]\n{rewrites}[ssh]\n\tvariant = simple\n")
    return {"PATH": os.environ["PATH"], "HOME": str(work), "GIT_CONFIG_GLOBAL": str(work / "gitconfig"), "GIT_SSH_COMMAND": str(ssh),
            "HTTPS_PROXY": "http://127.0.0.1:9"}


# GitHub's answers about a fix branch, which only the Rust asks for: the default branch, and one commit past it that saw made.
DEFAULT_BRANCH = [200, json.dumps({"default_branch": "main"})]
SAWS_COMMIT = [200, json.dumps({"total_commits": 1, "commits": [
    {"parents": [{"sha": "b"}], "commit": {role: {"name": "StayAwakeBot Security", "email": "security-bot@stayawake.local"} for role in ("author", "committer")}}]})]
# What the Rust says of a pull request GitHub did not close beside one it did; main leaves it out.
NOT_CLOSED = "; failed to close #8 (network/SSL or token scope)"
ONLY_THE_RUST_ASKS = (DEFAULT_BRANCH, SAWS_COMMIT)


def _listing(*names: str, fork: str = "", archived: str = "") -> list:
    """GitHub's answer to one page of an account's repositories."""
    rows = [{"full_name": name, "fork": name == fork, "archived": name == archived} for name in names]
    return [200, json.dumps(rows)]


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


def _body(text):
    """Parse the JSON a request body holds, None for no body."""
    return None if text is None else json.loads(text)


def _main_sweep(case: dict) -> dict:
    sent, answers = [], [list(answer) for answer in case["answers"] if answer not in ONLY_THE_RUST_ASKS]

    def urlopen(request, timeout=None, context=None):
        sent.append([request.get_method(), request.full_url.removeprefix("https://api.github.com"),
                     request.data.decode() if request.data is not None else None])
        status, body, *headers = answers.pop(0) if answers else (404, "{}")
        if status >= 300:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(body.encode()))
        return _Answer(body, headers[0] if headers else {})

    git = case.get("git", {})
    on_github = {slug: None if names is None else list(names) for slug, names in git.get("listed", {}).items()}

    def deleted(url, branch, env=None):
        if branch in git.get("undeletable", []):
            return False
        on_github[url.removeprefix("https://github.com/").removesuffix(".git")].remove(branch)
        return True

    @contextlib.contextmanager
    def cloned(slug, _token, depth=50):
        yield None if git.get("listed", {}).get(slug) is None else Path("/clone") / slug

    @contextlib.contextmanager
    def reached(slug, _token):
        yield f"https://github.com/{slug}.git", {}

    def graded(fn, display):
        fn()
        return remediator.FixOutcome(f"{display}: submitted", Grade.DONE, True, repository=display)

    out = io.StringIO()
    prog = Streamer(enabled=False, out=out)
    cfg = {"targets": {"github": {"users": case.get("configured_users", []), "orgs": case.get("configured_orgs", [])}}}
    selectors = {"users": case.get("users") or None, "orgs": case.get("orgs") or None, "slugs": case.get("slugs") or None}
    with mock.patch.object(github_api.urllib.request, "urlopen", urlopen), \
            mock.patch.object(auth, "resolve_token", lambda *a, **k: (TOKEN, "GH_SECURITY_TOKEN")), \
            mock.patch.object(pr_discard, "_listed_on_github", lambda slug, _t: None if on_github.get(slug) is None else list(on_github[slug])), \
            mock.patch.object(pr_discard.gitutil, "github_remote", reached), \
            mock.patch.object(pr_discard.gitutil, "delete_remote_branch", deleted), \
            mock.patch.object(remediator.resolution, "cloned_repo", cloned), \
            mock.patch.object(remediator.pr_submit, "submit_fix_pr", lambda *a, **k: None), \
            mock.patch.object(remediator, "_graded_fix", graded), \
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": ""}):
        if case["command"] == "fix":
            outcomes = [o.summary for o in remediator._fix_remote(cfg, None, None, [], prog, jobs=1, **selectors)]
        else:
            outcomes = remediator._discard_remote(cfg, None, case.get("branch", False), case.get("pr", False), prog, **selectors)
    return {"said": out.getvalue(), "requests": [[m, p, _body(b)] for m, p, b in sent], "outcomes": outcomes}


def _cases() -> list[dict]:
    two_named = {"slugs": ["your-org/one", "your-org/two"]}
    listed = {"listed": {"your-org/one": ["security/auto-clean", "security/auto-clean-main"], "your-org/two": []}}
    return [
        {"command": "discard", "branch": True, **two_named, "answers": [*SIGNED_IN, DEFAULT_BRANCH, SAWS_COMMIT, SAWS_COMMIT],
         "git": {**listed, "undeletable": ["security/auto-clean-main"]}},
        {"command": "discard", "pr": True, "orgs": ["your-org"],
         "answers": [_listing("your-org/one", "your-org/fork", "your-org/old", fork="your-org/fork", archived="your-org/old"), *SIGNED_IN,
                     [200, json.dumps([{"number": 7}])], [200, json.dumps({"number": 7, "state": "closed"})],
                     [200, json.dumps([{"number": 8}])], [422, "{}"]],
         "git": {"listed": {"your-org/one": ["security/auto-clean", "security/auto-clean-main"]}}},
        {"command": "discard", "branch": True, "pr": True, "configured_orgs": ["your-org"], "configured_users": ["your-user"],
         "answers": [_listing("your-user/a"), _listing("your-org/one"), *SIGNED_IN, DEFAULT_BRANCH, SAWS_COMMIT, [200, "[]"]],
         "git": {"listed": {"your-org/one": ["security/auto-clean"], "your-user/a": None}}},
        {"command": "discard", "branch": True, "answers": [_listing("your-user/mine"), *SIGNED_IN], "git": {"listed": {"your-user/mine": []}}},
        {"command": "discard", "branch": True, "users": ["nobody"], "answers": [[200, "[]"], *SIGNED_IN]},
        {"command": "discard", "branch": True, "slugs": ["not-a-slug", "your-org/one"], "answers": []},
        {"command": "discard", "pr": True, **two_named, "answers": REFUSED},
        {"command": "fix", **two_named, "answers": SIGNED_IN, "git": {"listed": {"your-org/one": []}}},
        {"command": "fix", "users": ["your-user"], "configured_orgs": ["your-org"],
         "answers": [_listing("your-user/b", "your-user/a"), *SIGNED_IN], "git": {"listed": {"your-user/a": [], "your-user/b": []}}},
        {"command": "fix", "configured_users": ["your-user"], "answers": [_listing("your-user/a"), *SIGNED_IN],
         "git": {"listed": {"your-user/a": []}}},
        {"command": "fix", "answers": [_listing("your-user/a"), *REFUSED]},
    ]


class RemoteSweepAsMains(ProbeCase):
    maxDiff = None
    package = "saw-cli"
    example = "remote_sweep_probe"

    def test_each_selector_picks_asks_and_says_what_mains_does(self):
        cases = _cases()
        rust_cases = [{**case, "token": TOKEN, "work": str(self.work / str(index))} for index, case in enumerate(cases)]
        for case in rust_cases:
            for folder in ("hooks", "neutral", "tmp", "kept"):
                (Path(case["work"]) / folder).mkdir(parents=True)
            case["env"] = _served(Path(case["work"]), case)
        for case, rust in zip(cases, self.probe(rust_cases)):
            with self.subTest(command=case["command"], selectors={k: case.get(k) for k in ("slugs", "users", "orgs")}):
                asked = [path for _, path, _ in rust["requests"] if "/compare/" in path or path == "/repos/your-org/one"]
                self.assertEqual(len(asked), sum(answer in ONLY_THE_RUST_ASKS for answer in case["answers"]))
                rust["requests"] = [[method, path, _body(body)] for method, path, body in rust["requests"] if path not in asked]
                rust["outcomes"] = [outcome.replace(NOT_CLOSED, "") for outcome in rust["outcomes"]]
                rust["said"] = rust["said"].replace(NOT_CLOSED, "")
                self.assertEqual(rust, _main_sweep(case))
