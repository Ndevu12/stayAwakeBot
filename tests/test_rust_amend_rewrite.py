"""The Rust `saw fix amend` rewrites a repository's history locally as main does, up to where the
rewritten branches are delivered: the same commits rebuilt, branches moved, questions asked, records
kept and outcome. Both sides judge a version by one sample marker and read the same remote heads."""
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import version_scan
from stayawake.bots.security.models import CONFIRMED, Finding, Severity
from stayawake.bots.security.pr import amend
from stayawake.bots.security.pr.outcome import BranchResult
from stayawake.bots.security.pr.resolve import DeliveryAnswer, DeliveryQuestion, Resolution
from stayawake.bots.security.remediation import oracle
from stayawake.bots.security.remediation.footprint import REMOVE_FILE
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.test_rust_amend_history_findings import FIXED, MARK, payload

SIGNATURE = "".join(reversed("ERUTANGIS PGP NIGEB-----")) + "-----"
OBJECT_ID = re.compile(r"\b[0-9a-f]{40}\b")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendRewriteMatchesMain(GitSandbox):
    maxDiff = None
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-act", "amend_rewrite_probe")

    def git(self, repo: Path, *args: str, feed: bytes | None = None) -> str:
        done = subprocess.run(["git", "-C", str(repo), *args], input=feed, capture_output=True, check=True,
                              env={**os.environ, **FIXED}, timeout=120)
        return done.stdout.decode().strip()

    def commit(self, repo: Path, name: str, files: dict, gone=()) -> None:
        for rel, text in files.items():
            (repo / rel).write_text(text)
        for rel in gone:
            (repo / rel).unlink()
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", name)

    def sign_head(self, repo: Path) -> None:
        """Give HEAD the signature header a signed commit carries."""
        raw = self.git(repo, "cat-file", "commit", "HEAD")
        headers, message = raw.split("\n\n", 1)
        signed = f"{headers}\ngpgsig {SIGNATURE}\n \n -----END PGP SIGNATURE-----\n\n{message}\n"
        oid = self.git(repo, "hash-object", "-t", "commit", "-w", "--stdin", feed=signed.encode())
        self.git(repo, "update-ref", "refs/heads/main", oid)

    def build(self, side: Path, signed: bool, held: bool, merge: bool = False) -> Path:
        """A payload at HEAD added beside a helper file, one only in a past commit, two branches."""
        repo = side / "repo"
        side.mkdir()
        self.git(side, "init", "-q", "-b", "main", str(repo))
        for key, value in (("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        self.commit(repo, "A", {"readme.md": "hello\n"})
        self.commit(repo, "B", {"evil.txt": payload("head"), "helper.txt": "helper\n"})
        self.commit(repo, "C", {"old.txt": payload("past")})
        if signed:
            self.sign_head(repo)
        self.git(repo, "branch", "feature")
        self.commit(repo, "D", {"readme.md": "two\n"}, gone=["old.txt"])
        if merge:
            self.git(repo, "checkout", "-q", "-b", "side")
            self.commit(repo, "S", {"side.txt": "side\n"})
            self.git(repo, "checkout", "-q", "main")
            self.git(repo, "merge", "-q", "--no-ff", "--no-commit", "side")
            self.commit(repo, "merge side", {"merged.txt": payload("merged")})
            self.git(repo, "branch", "-D", "side")
        if held:
            self.git(repo, "worktree", "add", "-q", str(side / "held"), "feature")
        else:
            self.git(repo, "checkout", "-q", "feature")
            self.commit(repo, "F", {"feature.txt": "feature\n"})
            self.git(repo, "checkout", "-q", "main")
        self.git(repo, "remote", "add", "origin", "git@github.com:your-org/your-repo.git")
        return repo

    def heads(self, repo: Path, unreadable=()) -> dict:
        names = self.git(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads").split()
        return {name: self.git(repo, "rev-parse", name) for name in names if name not in unreadable}

    def carries(self, repo: Path, treeish: str, path: str):
        done = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{treeish}:{path}"], capture_output=True)
        return "carries" if done.returncode == 0 and MARK.encode() in done.stdout else None

    def mark_scan(self, repo, _display, batch, _merges, *_rest):
        scanned = version_scan.BatchScan()
        for entry in batch:
            done = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", entry.oid], capture_output=True)
            if done.returncode != 0:
                scanned.unread.add(entry.path)
            elif MARK.encode() in done.stdout:
                scanned.findings.append((self.finding(entry.path), entry))
        return scanned

    @staticmethod
    def finding(path: str, commit: str | None = None) -> Finding:
        return Finding("payload", "worm", Severity.CRITICAL, path, "payload", remediation=REMOVE_FILE, confidence=CONFIRMED,
                       commit_sha=commit)

    def by_main(self, repo: Path, case: dict) -> dict:
        asked, pushed, delivered = [], [], []
        keep_only = amend.arrival_record.keep_only

        def kept_before_delivery(record, remaining):
            return True if delivered else keep_only(record, remaining)

        def resolver(question):
            if isinstance(question, DeliveryQuestion):
                files = [f.path for f in question.files]
                asked.append(["delivery", question.commit, files])
                action = case.get("delivery") or ""
                return DeliveryAnswer(action, tuple(files) if action == "take-out" else ())
            asked.append(["finding", question.path, getattr(question, "commit", "")])
            return Resolution("keep")

        def force_update(_repo, _slug, branch, _token, **_kw):
            pushed.append(branch)
            delivered.append(branch)
            return BranchResult(branch, True, None)

        scan = SimpleNamespace(findings=[self.finding(*found) if isinstance(found, list) else self.finding(found)
                                         for found in case["findings"]],
                               error_besides_unchecked_merges=None, merges_left_unchecked="")
        heads = case["remote_heads"]
        with mock.patch.dict(os.environ, FIXED), \
                mock.patch.object(amend.authority, "may_rewrite", lambda *_a, **_k: SimpleNamespace(permitted=True)), \
                mock.patch.object(amend.gitutil, "fetch_refs", lambda *_a, **_k: SimpleNamespace(ok=True, reason="")), \
                mock.patch.object(amend, "scan_target", lambda *_a, **_k: scan), \
                mock.patch.object(version_scan, "scan_batch", self.mark_scan), \
                mock.patch.object(amend, "every_signature", lambda _s: []), \
                mock.patch.object(oracle, "payload_matchers", lambda s: s), \
                mock.patch.object(oracle, "content_confirms", lambda content, *_a: MARK.encode() in content), \
                mock.patch.object(oracle, "survives", lambda r, *_a: lambda t, p: self.carries(Path(r), t, p)), \
                mock.patch.object(amend, "_signing_keys_on_github", lambda _t: []), \
                mock.patch.object(amend, "publishing_identity", lambda configured, _t: configured), \
                mock.patch.object(amend, "_read_remote_head", lambda _r, _s, name, _t: (name in heads, heads.get(name))), \
                mock.patch.object(amend, "_force_update_branch", force_update), \
                mock.patch.object(amend, "_survivors", lambda *_a: []), \
                mock.patch.object(amend.arrival_record, "keep_only", kept_before_delivery), \
                mock.patch.object(amend.arrival_record, "keep_decisions", lambda *_a: True):
            outcome = amend.amend_outcome(repo, "repo", None, [], None, "fake-token-for-tests",
                                          resolver=resolver if case.get("ask", True) else None)
        reasons = [[r.cause.value, r.detail, r.subjects] for r in outcome.reasons]
        if not pushed:
            return {"refused": {"completed": outcome.completed, "commit": outcome.commit, "reasons": reasons,
                                "recovery": bool(outcome.recovery)}, "asked": asked}
        isolated = [[b.name, b.reason.cause.value if b.reason else None] for b in outcome.branches if b.name not in pushed]
        leading = [r for r in reasons if r[0].startswith(("arrivals", "supplied"))]
        captured = any((Path(os.environ["XDG_STATE_HOME"]) / "saw" / "amend").rglob("capture.bundle"))
        return {"ready": {"label": outcome.commit, "removed": sorted(outcome.removed), "moved": sorted(pushed),
                          "isolated": isolated, "leading": leading, "added": [], "captured": captured}, "asked": asked}

    def by_rust(self, repo: Path, side: Path, case: dict) -> dict:
        request = {**case, "repo": str(repo), "mark": MARK, "scratch": str(side / "scratch"),
                   "empty_hooks": str(side / "hooks"), "neutral": str(side / "neutral" / "dir")}
        env = {**os.environ, **FIXED, "XDG_STATE_HOME": str(side / "state"), "DBUS_SESSION_BUS_ADDRESS": "disabled:"}
        done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True,
                              env=env, timeout=300)
        self.assertEqual(done.returncode, 0, done.stderr)
        answer = json.loads(done.stdout)
        if "ready" in answer:
            answer["ready"]["removed"] = sorted(answer["ready"]["removed"])
        return answer

    def state(self, repo: Path, side: Path) -> dict:
        """The refs as chains of trees and subjects in graph order, the checkouts' files and the records kept before delivery, ids masked."""
        refs = {}
        for ref in self.git(repo, "for-each-ref", "--format=%(refname)", "refs/heads", "refs/tags").split():
            refs[ref] = self.git(repo, "log", "--topo-order", "--format=%T %s %an %ae", ref).splitlines()
        checkouts = {}
        for checkout in (repo, side / "held"):
            if checkout.exists():
                checkouts[checkout.name] = [self.git(checkout, "status", "--porcelain"), self.git(checkout, "ls-files")]
        records = {}
        for found in sorted((side / "state").rglob("*")):
            if found.is_file() and found.suffix == ".json":
                records[str(found.relative_to(side / "state"))] = OBJECT_ID.sub("<id>", found.read_text())
        return {"refs": refs, "checkouts": checkouts, "records": records}

    def compare(self, case: dict, signed=False, held=False, merge=False):
        main_side, rust_side = self.root / "main", self.root / "rust"
        main_repo, rust_repo = self.build(main_side, signed, held, merge), self.build(rust_side, signed, held, merge)
        if merge:
            case = {**case, "findings": [*case["findings"], ["merged.txt", self.git(main_repo, "rev-parse", "main")]]}
        unreadable = case.pop("unreadable", ())
        case = {**case, "remote_heads": self.heads(main_repo, unreadable)}
        self.assertEqual(self.heads(main_repo), self.heads(rust_repo))
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(main_side / "state"), "HOME": str(main_side)}):
            main = self.by_main(main_repo, case)
        rust = self.by_rust(rust_repo, rust_side, case)
        self.assertEqual(rust, main)
        self.assertEqual(self.state(rust_repo, rust_side), self.state(main_repo, main_side))
        return main

    def test_an_arrival_kept_is_left_and_the_payload_taken_out(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "keep"})
        self.assertEqual(main["ready"]["moved"], ["feature", "main"])
        self.assertIn(["delivery", main["asked"][0][1], ["helper.txt"]], main["asked"])

    def test_an_arrival_taken_out_goes_with_the_payload(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "take-out"})
        self.assertIn("helper.txt", main["ready"]["removed"])

    def test_an_unanswered_arrival_is_recorded(self):
        main = self.compare({"findings": ["evil.txt"]})
        self.assertEqual(main["ready"]["leading"][0][0], "arrivals-undecided")

    def test_a_checkout_holding_a_branch_moves_with_it(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "keep"}, held=True)
        self.assertEqual(main["ready"]["moved"], ["feature", "main"])

    def test_a_signed_history_is_rewritten(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "keep"}, signed=True)
        self.assertTrue(main["ready"]["captured"])

    def test_a_payload_only_in_past_commits(self):
        main = self.compare({"findings": [], "ask": False})
        self.assertEqual(main["ready"]["removed"], ["old.txt"])

    def test_a_branch_whose_remote_cannot_be_read_is_refused(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "keep", "unreadable": ["main"]})
        self.assertIn("refused", main)

    def test_an_evil_merge_is_swept(self):
        main = self.compare({"findings": ["evil.txt"], "delivery": "keep"}, merge=True)
        self.assertIn("merged.txt", main["ready"]["removed"])
