"""The Rust `saw fix amend` delivers a rewritten history as main does, end to end: the same GitHub requests,
the same refs left on an origin served from this machine and the same outcome. GitHub answers from one
script on both sides, a stand-in ssh command serves the origin, and a version carrying one sample marker
is the payload."""
import io
import json
import os
import shutil
import subprocess
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import resolution, version_scan
from stayawake.bots.security.pr import amend
from stayawake.bots.security.pr.resolve import DeliveryAnswer, DeliveryQuestion, Resolution
from stayawake.bots.security.remediation import oracle
from stayawake.lib.adapters import github_api
from tests import test_rust_amend_rewrite as rewrite_case
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.test_rust_amend_github import _Answer
from tests.test_rust_amend_history_findings import FIXED, MARK

SLUG, TOKEN, API = "your-org/your-repo", "fake-token-for-tests", "https://api.github.com"
STAND_IN_SSH = ("#!/bin/sh\n"
                "# Serves the origin from this machine: the host is ignored, the path asked for is served.\n"
                "case \"$2\" in\n"
                "  git-receive-pack*) eval \"exec git receive-pack ${2#git-receive-pack }\" ;;\n"
                "  *) eval \"exec git upload-pack ${2#git-upload-pack }\" ;;\n"
                "esac\n")
REFUSING_HOOK = "#!/bin/sh\necho 'the branch moved on the remote' >&2\nexit 1\n"
GITHUB_ADDRESSES = ("https://github.com/", "https://x-access-token@github.com/", "git@github.com:")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendEndToEndMatchesMain(GitSandbox):
    maxDiff = None
    git, commit, sign_head, build, carries, mark_scan = (vars(rewrite_case.AmendRewriteMatchesMain)[name] for name in
                                                         ("git", "commit", "sign_head", "build", "carries", "mark_scan"))
    finding = vars(rewrite_case.AmendRewriteMatchesMain)["finding"]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-act", "amend_delivery_probe")

    def side(self, side: Path, case: dict) -> tuple[Path, Path, dict]:
        """The repository, its origin served from `served` and the git settings that reach it."""
        repo = self.build(side, case.get("signed", False), False, case.get("merge", False))
        if case.get("tag"):
            self.git(repo, "tag", "v1", "main~1")
        origin = side / "served" / "your-org" / "your-repo.git"
        origin.parent.mkdir(parents=True)
        self.git(side, "clone", "-q", "--bare", str(repo), str(origin))
        if case.get("refuse"):
            hook = origin / "hooks" / "pre-receive"
            hook.write_text(REFUSING_HOOK)
            hook.chmod(0o755)
        ssh = side / "bin" / "stand-in-ssh"
        ssh.parent.mkdir()
        ssh.write_text(STAND_IN_SSH)
        ssh.chmod(0o755)
        rewrites = "".join(f"\tinsteadOf = {address}\n" for address in GITHUB_ADDRESSES)
        settings = side / "gitconfig"
        settings.write_text(f"[url \"ssh://stand-in-host{side / 'served'}/\"]\n{rewrites}[ssh]\n\tvariant = simple\n"
                            "[user]\n\tname = Ada\n\temail = ada@example.test\n")
        env = {**FIXED, "GIT_CONFIG_GLOBAL": str(settings), "GIT_SSH_COMMAND": str(ssh), "HOME": str(side),
               "XDG_STATE_HOME": str(side / "state"), "DBUS_SESSION_BUS_ADDRESS": "disabled:"}
        return repo, origin, env

    @staticmethod
    def answer(case: dict, path: str) -> tuple[int, str]:
        """GitHub's scripted answer to one request: an admin sign-in, its account, no keys, and the protection asked."""
        repository = f"/repos/{SLUG}"
        if path == repository:
            return 200, json.dumps({"owner": {"login": "your-org"}, "permissions": {"admin": True, "push": True},
                                    "forks_count": case.get("forks", 0)})
        if path == "/user":
            return 200, json.dumps({"login": "your-user", "id": 7})
        if path.startswith("/users/your-user/ssh_signing_keys"):
            return 200, "[]"
        if path.startswith(f"{repository}/branches/"):
            branch = path[len(f"{repository}/branches/"):]
            if branch.endswith("/protection"):
                return 200, json.dumps({"allow_force_pushes": {"enabled": False}})
            return 200, json.dumps({"protected": branch in case.get("protected", ())})
        return 404, "{}"

    def by_main(self, repo: Path, env: dict, case: dict) -> tuple[dict, list, list]:
        sent, answers, asked = [], [], []

        def urlopen(request, timeout=None, context=None):
            path = request.full_url[len(API):]
            status, body = self.answer(case, path)
            sent.append([request.get_method(), path])
            answers.append([status, body])
            if status >= 300:
                raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(body.encode()))
            return _Answer(body)

        def resolver(question):
            if isinstance(question, DeliveryQuestion):
                files = [f.path for f in question.files]
                asked.append(["delivery", question.commit, files])
                action = case.get("delivery") or ""
                return DeliveryAnswer(action, tuple(files) if action == "take-out" else ())
            asked.append(["finding", question.path, getattr(question, "commit", "")])
            return Resolution("keep")

        scan = SimpleNamespace(findings=[self.finding(*found) if isinstance(found, list) else self.finding(found)
                                         for found in case["findings"]],
                               error_besides_unchecked_merges=None, merges_left_unchecked="")
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(github_api.urllib.request, "urlopen", urlopen), \
                mock.patch.object(github_api.time, "sleep", lambda _s: None), \
                mock.patch.object(amend, "scan_target", lambda *_a, **_k: scan), \
                mock.patch.object(version_scan, "scan_batch", self.mark_scan), \
                mock.patch.object(amend, "every_signature", lambda _s: []), \
                mock.patch.object(oracle, "payload_matchers", lambda s: s), \
                mock.patch.object(oracle, "content_confirms", lambda content, *_a: MARK.encode() in content), \
                mock.patch.object(oracle, "survives", lambda r, *_a: lambda t, p: self.carries(Path(r), t, p)):
            ask = resolver if case.get("ask", True) else None
            if case.get("remote"):
                with resolution.cloned_repo(SLUG, TOKEN, depth=None) as clone:
                    outcome = amend.amend_outcome(clone, SLUG, None, [], None, TOKEN, resolver=ask)
            else:
                outcome = amend.amend_outcome(repo, "repo", None, [], None, TOKEN, resolver=ask)

        def reason(r):
            return [r.cause.value, r.detail, r.subjects, r.said] if r is not None else None
        shown = {"completed": outcome.completed, "commit": outcome.commit, "removed": sorted(outcome.removed),
                 "recovery": bool(outcome.recovery), "reasons": [reason(r) for r in outcome.reasons],
                 "branches": [[b.name, b.force_updated, reason(b.reason)] for b in outcome.branches]}
        return {"outcome": shown, "asked": asked, "requests": sent}, answers, sent

    def by_rust(self, repo: Path, side: Path, env: dict, case: dict, answers: list) -> dict:
        request = {**case, "repo": str(repo), "mark": MARK, "scratch": str(side / "scratch"), "answers": answers,
                   "empty_hooks": str(side / "hooks"), "neutral": str(side / "neutral" / "dir")}
        done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True,
                              env={**os.environ, **env}, timeout=300)
        self.assertEqual(done.returncode, 0, done.stderr)
        answer = json.loads(done.stdout)
        answer.pop("repo", None)
        answer["outcome"]["removed"] = sorted(answer["outcome"]["removed"])
        return answer

    def refs(self, repo: Path) -> dict:
        """Each branch and tag as its chain of trees, subjects and authors in graph order: ids and dates left out."""
        refs = {}
        for ref in self.git(repo, "for-each-ref", "--format=%(refname)", "refs/heads", "refs/tags").split():
            refs[ref] = self.git(repo, "log", "--topo-order", "--format=%T %s %an %ae", ref).splitlines()
        return refs

    @staticmethod
    def shown(answer: dict, side: Path) -> dict:
        """An answer with its side's folder masked. Main lists the branches, and asks about them, in the order a
        Python set of the payload's commits iterates in, which varies by run when several commits carry it: both are sorted."""
        shown = json.loads(json.dumps(answer).replace(str(side), "<side>"))
        shown["outcome"]["branches"].sort()
        shown["requests"].sort()
        return shown

    def compare(self, case: dict) -> dict:
        main_side, rust_side = self.root / "main", self.root / "rust"
        main_repo, main_origin, main_env = self.side(main_side, case)
        rust_repo, rust_origin, rust_env = self.side(rust_side, case)
        if case.get("merge"):
            case = {**case, "findings": [*case["findings"], ["merged.txt", self.git(main_repo, "rev-parse", "main")]]}
        main, answers, sent = self.by_main(main_repo, main_env, case)
        rust = self.by_rust(rust_repo, rust_side, rust_env, case, answers)
        self.assertEqual(self.shown(rust, rust_side), self.shown(main, main_side))
        self.assertEqual(self.refs(rust_origin), self.refs(main_origin))
        self.assertEqual(self.refs(rust_repo), self.refs(main_repo))
        self.assertTrue(sent, "main asked GitHub nothing")
        return main["outcome"]

    def test_a_payload_in_one_past_commit_is_replaced_on_every_branch(self):
        outcome = self.compare({"findings": [], "ask": False})
        self.assertEqual([b[:2] for b in outcome["branches"]], [["feature", True], ["main", True]])
        self.assertEqual(outcome["removed"], ["old.txt"])

    def test_an_arrival_kept_beside_a_payload_on_several_branches(self):
        outcome = self.compare({"findings": ["evil.txt"], "delivery": "keep"})
        self.assertTrue(outcome["completed"])

    def test_an_evil_merge_is_delivered(self):
        outcome = self.compare({"findings": ["evil.txt"], "delivery": "keep", "merge": True})
        self.assertIn("merged.txt", outcome["removed"])

    def test_a_protected_branch_goes_aside(self):
        outcome = self.compare({"findings": [], "ask": False, "protected": ["main"]})
        self.assertIn("branch-protected", [b[2][0] for b in outcome["branches"] if b[2]])

    def test_a_tag_left_at_a_replaced_commit_is_named(self):
        outcome = self.compare({"findings": [], "ask": False, "tag": True, "forks": 2})
        self.assertIn("tags-at-replaced-commit", [r[0] for r in outcome["reasons"]])

    def test_a_signed_history_is_delivered(self):
        outcome = self.compare({"findings": ["evil.txt"], "delivery": "keep", "signed": True})
        self.assertTrue(outcome["branches"])

    def test_a_refused_push_puts_the_branches_back(self):
        outcome = self.compare({"findings": [], "ask": False, "refuse": True})
        self.assertFalse(outcome["completed"])
        self.assertIn("push-refused", [b[2][0] for b in outcome["branches"] if b[2]])

    def test_the_remote_form_amends_a_whole_clone_past_its_checks(self):
        outcome = self.compare({"findings": [], "ask": False, "remote": True})
        gates = {"no-remote", "no-credential", "not-permitted-to-rewrite", "history-incomplete", "remote-refs-unreadable"}
        self.assertNotIn(outcome["reasons"][0][0], gates)
