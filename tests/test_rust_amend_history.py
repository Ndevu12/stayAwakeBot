"""The git core of `saw fix amend` rebuilds commits and moves branches exactly as main's does: the same
rebuilt commits (their committer dates and signatures set aside), the same refs and checkouts left,
and the same refusals."""
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git.write import amend
from stayawake.lib.signing.commits import SigningStatus, signing_status
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

ZERO = "0" * 40
WHEN = "1700000000 +0100"
FIXED = {"GIT_AUTHOR_NAME": "Ada", "GIT_AUTHOR_EMAIL": "ada@example.test", "GIT_AUTHOR_DATE": WHEN,
         "GIT_COMMITTER_NAME": "Ada", "GIT_COMMITTER_EMAIL": "ada@example.test", "GIT_COMMITTER_DATE": WHEN}
UNSIGNED = SigningStatus(required=False, available=False, reason="", signature_format="openpgp")
OPERATOR = ("Operator", "operator@example.test")
COMMITTER_DATE = re.compile(rb"^(committer .*> )\d+ [+-]\d{4}$", re.M)
SIGNATURE = re.compile(rb"^gpgsig .*?\n(?! )", re.M | re.S)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendHistoryMatchesMain(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-git", "amend_history_probe")

    def fixture(self, repo: Path, *args: str, stdin: bytes | None = None) -> str:
        """Run git to build a twin with every date fixed, giving both twins the same ids."""
        done = subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True, check=True,
                              env={**os.environ, **FIXED}, timeout=120)
        return done.stdout.decode().strip()

    def literal_commit(self, repo: Path, tree: str, parent: str, author: bytes, extra: bytes, message: bytes) -> str:
        """Store a commit exactly as written, whatever git would refuse to make itself."""
        raw = (b"tree " + tree.encode() + b"\nparent " + parent.encode() + b"\nauthor " + author
               + b"\ncommitter Ada <ada@example.test> 1700000000 +0100\n" + extra + b"\n" + message)
        return self.fixture(repo, "hash-object", "--literally", "-t", "commit", "-w", "--stdin", stdin=raw)

    def build(self, twin: Path, *, signed: bool = False, linked: bool = False, globally_named: bool = False) -> dict:
        """Make a twin: linear commits, a feature branch merged into main, a tag and a remote branch."""
        repo = twin / "repo"
        self.fixture(twin.parent, "init", "-q", "-b", "main", str(repo))
        identity = () if globally_named else (("user.name", "T"), ("user.email", "t@t.test"))
        for key, value in (*identity, ("commit.gpgsign", "false")):
            self.fixture(repo, "config", key, value)
        ids = {}

        def commit(name: str, files: dict) -> None:
            for rel, text in files.items():
                (repo / rel).write_text(text)
            self.fixture(repo, "add", "-A")
            self.fixture(repo, "commit", "-qm", f"{name}\n\nbody of {name}\n")
            ids[name] = self.fixture(repo, "rev-parse", "HEAD")
        commit("A", {"a.txt": "one\n"})
        commit("B", {"a.txt": "two\n", "b.txt": "bee\n"})
        self.fixture(repo, "branch", "feature")
        commit("C", {"c.txt": "sea\n"})
        self.fixture(repo, "checkout", "-q", "feature")
        commit("D", {"d.txt": "dee\n"})
        self.fixture(repo, "checkout", "-q", "main")
        self.fixture(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature")
        ids["M"] = self.fixture(repo, "rev-parse", "HEAD")
        self.fixture(repo, "tag", "v1", ids["B"])
        self.fixture(repo, "update-ref", "refs/remotes/origin/main", ids["C"])
        for name in "ABCDM":
            ids[name + "^{tree}"] = self.fixture(repo, "rev-parse", ids[name] + "^{tree}")
        tree, parent = ids["B^{tree}"], ids["B"]
        ids["encoded"] = self.literal_commit(repo, tree, parent, b"Ada <ada@example.test> " + WHEN.encode(), b"encoding ISO-8859-1\n", b"plain\n")
        ids["latin"] = self.literal_commit(repo, tree, parent, b"Ada <ada@example.test> " + WHEN.encode(), b"", b"caf\xe9\n")
        ids["authorless"] = self.literal_commit(repo, tree, parent, b"nobody at all", b"", b"who\n")
        ids["unknown zone"] = self.literal_commit(repo, tree, parent, b"Ada <> 1700000000 -0000", b"", b"no trailing newline")
        if linked:
            self.fixture(repo, "worktree", "add", "-q", str(twin / "linked"), "feature")
        if signed:
            for key, value in (("gpg.format", "ssh"), ("user.signingkey", str(self.root / "key")), ("commit.gpgsign", "true")):
                self.fixture(repo, "config", key, value)
        return ids

    def twins(self, **shape) -> tuple[list[Path], dict]:
        if shape.get("signed") and not (self.root / "key").exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / "key")], check=True, capture_output=True)
        self.made = getattr(self, "made", 0) + 1
        roots = [self.root / f"main-{self.made}", self.root / f"rust-{self.made}"]
        found = [self.build(root, **shape) for root in roots]
        self.assertEqual(found[0], found[1])
        return roots, found[0]

    def by_rust(self, request: dict, twin: Path) -> object:
        request = {**request, "empty_hooks": str(twin / "hooks"), "neutral": str(twin / "neutral" / "dir")}
        done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True, check=True, timeout=120)
        return json.loads(done.stdout)

    def by_main(self, request: dict) -> object:
        repo, op = request["repo"], request["op"]
        heads = [(head["name"], head["tip"], head["old"]) for head in request.get("heads", [])]
        try:
            if op == "rewrite_commit":
                committer = tuple(request["committer"]) if request.get("committer") else None
                commit, kind, refusal = amend.rewrite_commit(repo, request["commit"], request["tree"], request["parents"],
                                                             request["status"], committer=committer)
                return {"commit": commit, "kind": kind, "refusal": refusal}
            if op == "discarded_delta":
                return amend.discarded_delta(repo, request["merge"], request["tree"])
            if op == "checkout_holding":
                holder = amend.checkout_holding(repo, request["branch"])
                return {"worktree": None if holder is None else str(holder)}
            if op == "point_branch_at":
                return amend.point_branch_at(repo, request["branch"], request["new"], request["old"])
            if op == "point_branches":
                return amend.point_branches(repo, heads, request["new_tips"])
            return amend.restore_branches(repo, heads, request["moved"], request["failed"])
        except amend.AmendUnwindFailed as failed:
            return {"unwind_failed": {"unrestored": failed.unrestored, "moved": failed.moved}}
        except OSError:
            return {"error": True}

    def described(self, twin: Path, answer):
        """Write an answer with each rebuilt commit as its normalised bytes and each path from the twin."""
        if isinstance(answer, dict) and answer.get("commit"):
            return {**answer, "commit": self.normalised(twin / "repo", answer["commit"])}
        if isinstance(answer, dict) and answer.get("worktree"):
            return {"worktree": str(Path(answer["worktree"]).relative_to(twin))}
        return answer

    def normalised(self, repo: Path, commit: str) -> str:
        raw = self.raw_commit(repo, commit)
        raw = SIGNATURE.sub(lambda found: b"gpgsig <signed>\n" if found.group(0).startswith(b"gpgsig -----BEGIN SSH SIGNATURE") else b"gpgsig <other>\n", raw)
        return COMMITTER_DATE.sub(rb"\1<date>", raw).decode("utf-8", "replace")

    def left(self, twin: Path) -> dict:
        """Read the refs, each checkout's files and what git says each checkout holds uncommitted."""
        state = {"refs": self.git(twin / "repo", "for-each-ref", "--format=%(refname) %(objectname)")}
        for checkout in ("repo", "linked"):
            folder = twin / checkout
            if folder.is_dir():
                state[checkout] = {str(path.relative_to(folder)): path.read_text() for path in sorted(folder.rglob("*"))
                                   if path.is_file() and ".git" not in path.relative_to(folder).parts}
                state[checkout + " status"] = self.git(folder, "status", "--porcelain")
        return state

    def same(self, op: str, request_of, *, before=None, **shape) -> object:
        roots, ids = self.twins(**shape)
        found = []
        for twin, by_main in ((roots[0], True), (roots[1], False)):
            if before:
                before(twin / "repo", ids)
            request = {"op": op, "repo": str(twin / "repo"), **request_of(ids, twin)}
            if by_main:
                answer = self.by_main(request)
            else:
                status = request.pop("status", UNSIGNED)
                answer = self.by_rust({**request, "signs": status.available, "settings": [list(pair) for pair in status.config]}, twin)
            found.append({"answer": self.described(twin, answer), "left": self.left(twin)})
        self.assertEqual(found[1], found[0])
        return found[0]["answer"]

    def rewritten(self, commit: str, tree: str, parents: list, committer=OPERATOR, status=UNSIGNED, **shape):
        return self.same("rewrite_commit", lambda ids, twin: {
            "commit": ids.get(commit, commit), "tree": ids.get(tree, tree), "parents": [ids[parent] for parent in parents],
            "committer": list(committer) if committer else None, "status": status}, **shape)

    def test_a_linear_commit_is_rebuilt_on_new_parents_keeping_its_author_and_message(self):
        answer = self.rewritten("C", "A^{tree}", ["A"])
        self.assertIn("committer Operator <operator@example.test> <date>", answer["commit"])
        self.assertIn("author Ada <ada@example.test> 1700000000 +0100", answer["commit"])

    def test_the_repository_s_identity_commits_when_no_committer_is_given(self):
        answer = self.rewritten("C", "C^{tree}", ["B"], committer=None)
        self.assertIn("committer T <t@t.test> <date>", answer["commit"])

    def test_the_operator_s_global_identity_commits_when_the_repository_names_none(self):
        settings = self.root / "global.gitconfig"
        settings.write_text("[user]\n\tname = Global Operator\n\temail = global@example.test\n")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
            answer = self.rewritten("C", "C^{tree}", ["B"], committer=None, globally_named=True)
        self.assertIn("committer Global Operator <global@example.test> <date>", answer["commit"])

    def test_a_merge_and_a_root_commit_keep_their_shape(self):
        self.assertEqual(self.rewritten("M", "B^{tree}", ["C", "D"])["commit"].count("\nparent "), 2)
        self.assertNotIn("parent ", self.rewritten("A", "A^{tree}", [])["commit"])

    def test_an_unknown_timezone_and_an_empty_email_are_kept_as_written(self):
        answer = self.rewritten("unknown zone", "A^{tree}", ["A"])
        self.assertIn("author Ada <> 1700000000 ", answer["commit"])

    def test_what_a_rebuilt_commit_cannot_carry_is_refused(self):
        self.assertEqual(self.rewritten("encoded", "A^{tree}", ["A"])["kind"], "headers")
        self.assertEqual(self.rewritten("latin", "A^{tree}", ["A"])["kind"], "message-encoding")
        self.assertEqual(self.rewritten("authorless", "A^{tree}", ["A"])["refusal"], "the original author could not be read")
        self.assertEqual(self.rewritten("1" * 40, "A^{tree}", ["A"])["refusal"], "the original commit could not be read")
        self.assertEqual(self.rewritten("C", "2" * 40, ["A"])["kind"], "write")

    def test_a_repository_that_signs_gets_a_signed_rebuilt_commit(self):
        roots, _ = self.twins(signed=True)
        status = signing_status(roots[0] / "repo")
        self.assertTrue(status.available, status.reason)
        self.assertIn("gpgsig <signed>", self.rewritten("C", "A^{tree}", ["A"], status=status, signed=True)["commit"])

    def test_what_replacing_a_merge_loses_is_listed(self):
        self.assertEqual(self.same("discarded_delta", lambda ids, twin: {"merge": ids["M"], "tree": ids["B^{tree}"]}), ["c.txt", "d.txt"])
        self.assertEqual(self.same("discarded_delta", lambda ids, twin: {"merge": ids["M"], "tree": "3" * 40}),
                         ["a.txt", "b.txt", "c.txt", "d.txt"])
        self.assertIsNone(self.same("discarded_delta", lambda ids, twin: {"merge": "4" * 40, "tree": "3" * 40}))

    def test_the_checkout_holding_a_branch_is_found_in_every_worktree(self):
        self.assertEqual(self.same("checkout_holding", lambda ids, twin: {"branch": "main"}, linked=True), {"worktree": "repo"})
        self.assertEqual(self.same("checkout_holding", lambda ids, twin: {"branch": "feature"}, linked=True), {"worktree": "linked"})
        self.assertEqual(self.same("checkout_holding", lambda ids, twin: {"branch": "nowhere"}), {"worktree": None})

    def test_a_branch_moves_by_compare_and_swap_and_its_checkout_follows(self):
        self.assertTrue(self.same("point_branch_at", lambda ids, twin: {"branch": "feature", "new": ids["C"], "old": ids["D"]}))
        self.assertFalse(self.same("point_branch_at", lambda ids, twin: {"branch": "feature", "new": ids["C"], "old": ids["B"]}))
        self.assertTrue(self.same("point_branch_at", lambda ids, twin: {"branch": "main", "new": ids["D"], "old": ids["M"]}))
        self.assertTrue(self.same("point_branch_at", lambda ids, twin: {"branch": "feature", "new": ids["B"], "old": ids["D"]}, linked=True))

    def test_a_checkout_holding_uncommitted_work_refuses_the_move(self):
        dirty = lambda repo, ids: (repo / "a.txt").write_text("mine\n")
        self.assertFalse(self.same("point_branch_at", lambda ids, twin: {"branch": "main", "new": ids["D"], "old": ids["M"]}, before=dirty))

    def test_branches_move_together_or_go_back(self):
        heads = lambda ids, wrong: [{"name": "feature", "tip": ids["D"], "old": ids["D"]}, {"name": "main", "tip": ids["M"], "old": wrong or ids["M"]}]
        moved = self.same("point_branches", lambda ids, twin: {"heads": heads(ids, None), "new_tips": {ids["D"]: ids["B"], ids["M"]: ids["C"]}})
        self.assertEqual(sorted(moved), ["feature", "main"])
        self.assertIsNone(self.same("point_branches", lambda ids, twin: {"heads": heads(ids, ids["A"]), "new_tips": {ids["D"]: ids["B"], ids["M"]: ids["C"]}}))

    def test_moved_branches_are_put_back_and_created_ones_deleted(self):
        def moved(repo, ids):
            self.fixture(repo, "update-ref", "refs/heads/feature", ids["B"])
            self.fixture(repo, "update-ref", "refs/heads/fresh", ids["C"])
        self.assertEqual(self.same("restore_branches", lambda ids, twin: {
            "heads": [{"name": "feature", "tip": ids["D"], "old": ids["D"]}, {"name": "fresh", "tip": ids["C"], "old": ZERO}],
            "moved": {"feature": ids["B"], "fresh": ids["C"]}, "failed": ["feature", "fresh", "ghost"]}, before=moved), [])


if __name__ == "__main__":
    unittest.main()
