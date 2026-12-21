"""The git core of `saw fix amend` rebuilds commits and moves branches exactly as main's does: the same
rebuilt commits (their committer dates and signatures set aside), the same refs and checkouts left,
and the same refusals."""
import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git.write import amend, replace
from stayawake.lib.signing.commits import SigningStatus, signing_args, signing_status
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
        self.fixture(repo, "checkout", "-q", "--detach", ids["B"])
        commit("E", {"e.txt": "e\n"})
        self.fixture(repo, "checkout", "-q", "main")
        ids["X"] = self.edited_merge(repo, ids)
        if linked:
            self.fixture(repo, "worktree", "add", "-q", str(twin / "linked"), "feature")
        if signed:
            for key, value in (("gpg.format", "ssh"), ("user.signingkey", str(self.root / "key")), ("commit.gpgsign", "true")):
                self.fixture(repo, "config", key, value)
        return ids

    def edited_merge(self, repo: Path, ids: dict) -> str:
        """Store a merge of C and E edited by hand, writing no tree of the clean merge itself."""
        self.fixture(repo, "read-tree", ids["C"])
        blob = lambda text: self.fixture(repo, "hash-object", "-w", "--stdin", stdin=text)
        for name, oid in (("e.txt", self.fixture(repo, "rev-parse", ids["E"] + ":e.txt")), ("a.txt", blob(b"edited\n")), ("extra.txt", blob(b"kept\n"))):
            self.fixture(repo, "update-index", "--add", "--cacheinfo", "100644", oid, name)
        tree = self.fixture(repo, "write-tree")
        self.fixture(repo, "reset", "-q", "--hard")
        return self.fixture(repo, "commit-tree", tree, "-p", ids["C"], "-p", ids["E"], "-m", "edited merge")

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
                keep = None if request.get("keep") is None else frozenset(request["keep"])
                restage = None if request.get("restage") is None else {
                    path.encode(): entry and (entry[0].encode(), entry[1].encode(), b"0") for path, entry in request["restage"].items()}
                staging = {}
                moved = amend.point_branch_at(repo, request["branch"], request["new"], request["old"], keep=keep,
                                              staging=staging, restage=restage)
                return {"moved": moved, "staging": staged(staging)} if request.get("record_staging") else moved
            if op == "point_branches":
                staging = {}
                keep = {name: frozenset(paths) for name, paths in request.get("keep", {}).items()}
                moved = amend.point_branches(repo, heads, request["new_tips"], keep=keep, staging=staging)
                if request.get("record_staging"):
                    return {"moved": moved, "staging": {name: staged(kept) for name, kept in staging.items()}}
                return moved
            if op in ("replacement_tree", "replacement_commit"):
                carrying = request.get("carrying")
                still_carries = None if carrying is None else (lambda source, path: path in carrying)
                if op == "replacement_tree":
                    found = replace.replacement_tree(repo, request["commit"], request["flagged"], still_carries)
                else:
                    committer = tuple(request["committer"]) if request.get("committer") else None
                    found = amend.replacement_commit(repo, request["commit"], request["flagged"], request.get("status", UNSIGNED),
                                                     still_carries, committer=committer)
                return {"tree": found.tree, "commit": found.sha, "plan": [[path, entry and list(entry)] for path, entry in found.plan],
                        "reverted": list(found.reverted), "removed": list(found.removed), "recovered": list(found.recovered),
                        "kind": found.kind, "refusal": found.refusal}
            if op == "signing_status":
                registered = request.get("registered")
                status = signing_status(repo, history_is_signed=request.get("history_is_signed", False),
                                        registered_signing_keys=None if registered is None else (lambda: registered))
                return {"required": status.required, "available": status.available, "reason": status.reason,
                        "signature_format": status.signature_format, "args": list(signing_args(status))}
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

    def staged_change(self, repo: Path, ids: dict) -> None:
        (repo / "a.txt").write_text("mine\n")
        self.fixture(repo, "add", "a.txt")

    def test_a_kept_path_stays_staged_across_the_move_and_is_recorded(self):
        answer = self.same("point_branch_at", lambda ids, twin: {"branch": "main", "new": ids["A"], "old": ids["M"], "keep": ["a.txt"],
                                                                  "record_staging": True}, before=self.staged_change)
        self.assertTrue(answer["moved"])
        self.assertEqual(list(answer["staging"]), ["a.txt"])

    def test_work_in_the_way_that_is_not_kept_refuses_the_move(self):
        self.assertFalse(self.same("point_branch_at", lambda ids, twin: {"branch": "main", "new": ids["A"], "old": ids["M"], "keep": []},
                                   before=self.staged_change))

    def test_a_kept_move_is_put_back_with_its_staging_when_a_later_branch_fails(self):
        answer = self.same("point_branches", lambda ids, twin: {
            "heads": [{"name": "main", "tip": ids["M"], "old": ids["M"]}, {"name": "feature", "tip": ids["D"], "old": ids["A"]}],
            "new_tips": {ids["M"]: ids["A"], ids["D"]: ids["B"]}, "keep": {"main": ["a.txt"]}, "record_staging": True}, before=self.staged_change)
        self.assertIsNone(answer["moved"])
        self.assertEqual(list(answer["staging"]["main"]), ["a.txt"])

    def replaced(self, op: str, commit: str, flagged: list, **request):
        return self.same(op, lambda ids, twin: {"commit": ids.get(commit, commit), "flagged": flagged, **request})

    def test_a_merge_edited_by_hand_gets_the_clean_merge_back_at_the_flagged_path(self):
        answer = self.replaced("replacement_tree", "X", ["a.txt"])
        self.assertEqual((answer["reverted"], answer["removed"], answer["kind"]), (["a.txt"], [], ""))
        roots = [self.root / f"main-{self.made}", self.root / f"rust-{self.made}"]
        _, ids = self.twins()
        merged = self.git(roots[0] / "repo", "merge-tree", "--write-tree", ids["C"], ids["E"]).strip()
        self.assertEqual(self.git(roots[1] / "repo", "cat-file", "-t", merged).strip(), "tree")

    def test_the_replacement_commit_of_an_edited_merge_keeps_its_parents_and_message(self):
        answer = self.replaced("replacement_commit", "X", ["a.txt"], committer=list(OPERATOR))
        self.assertEqual(answer["commit"].count("\nparent "), 2)
        self.assertIn("edited merge", answer["commit"])

    def test_a_path_no_parent_held_is_removed_and_one_a_parent_held_is_reverted(self):
        self.assertEqual(self.replaced("replacement_tree", "C", ["c.txt"])["removed"], ["c.txt"])
        self.assertEqual(self.replaced("replacement_tree", "B", ["a.txt", ""])["reverted"], ["a.txt"])

    def test_what_has_no_clean_version_is_refused(self):
        self.assertEqual(self.replaced("replacement_tree", "B", [])["kind"], "unnamed")
        self.assertEqual(self.replaced("replacement_tree", "1" * 40, ["a.txt"])["refusal"], "its parents could not be read at 111111111111")
        self.assertEqual(self.replaced("replacement_tree", "X", ["a.txt"], carrying=["a.txt"])["kind"], "baseline-carries-payload")
        self.assertEqual(self.replaced("replacement_commit", "B", ["a.txt"], committer=None, carrying=["a.txt"])["refusal"], "a.txt")

    def folder_over_a_file(self, repo: Path, ids: dict) -> None:
        """Store a commit whose parent holds the file `dir` and which holds `dir/inner.txt` in its place."""
        blob = self.fixture(repo, "hash-object", "-w", "--stdin", stdin=b"file\n")
        tree = lambda line: self.fixture(repo, "mktree", stdin=line.encode())
        parent = self.fixture(repo, "commit-tree", tree(f"100644 blob {blob}\tdir\n"), "-m", "file")
        inner = tree(f"100644 blob {blob}\tinner.txt\n")
        folder = tree(f"040000 tree {inner}\tdir\n")
        ids["over a file"] = self.fixture(repo, "commit-tree", folder, "-p", parent, "-m", "folder")

    def test_a_clean_file_that_would_replace_a_folder_is_not_written(self):
        answer = self.same("replacement_tree", lambda ids, twin: {"commit": ids["over a file"], "flagged": ["dir"]}, before=self.folder_over_a_file)
        self.assertEqual(answer["kind"], "write")

    def decided(self, before=None, settings: str = "", **request):
        operator = self.root / f"operator-{getattr(self, 'made', 0)}.gitconfig"
        operator.write_text(settings)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(operator), "HOME": str(self.root / "home")}):
            os.environ.pop("SSH_AUTH_SOCK", None)
            return self.same("signing_status", lambda ids, twin: request, before=before, signed=bool(request.pop("signed", False)))

    def test_nothing_asks_for_a_signature(self):
        self.assertFalse(self.decided()["required"])
        self.assertTrue(self.decided(settings="[gpg]\n\tprogram = /nonexistent/signer\n", history_is_signed=True)["required"])

    def test_an_ssh_key_that_signs_makes_signing_available(self):
        answer = self.decided(signed=True)
        self.assertEqual((answer["available"], answer["signature_format"]), (True, "ssh"), answer["reason"])

    def test_an_openpgp_signer_that_signs_makes_signing_available(self):
        signer = self.root / "signer"
        signer.write_text("#!/bin/sh\ncat >/dev/null\nprintf '\\n[GNUPG:] SIG_CREATED D 22 8 00 1700000000 X\\n' >&2\n"
                          "printf -- '-----BEGIN PGP %s-----\\n\\nsig\\n-----END PGP %s-----\\n' SIGNATURE SIGNATURE\n")
        signer.chmod(0o755)
        answer = self.decided(lambda repo, ids: self.fixture(repo, "config", "commit.gpgsign", "true"), f"[gpg]\n\tprogram = {signer}\n")
        self.assertEqual((answer["available"], answer["signature_format"]), (True, "openpgp"), answer["reason"])

    def test_a_signer_that_cannot_run_leaves_the_signature_owed(self):
        answer = self.decided(lambda repo, ids: self.fixture(repo, "config", "commit.gpgsign", "true"), "[gpg]\n\tprogram = /nonexistent/signer\n")
        self.assertEqual((answer["required"], answer["available"]), (True, False))

    def test_a_signer_that_hangs_is_given_up_on_within_the_limit(self):
        signer = self.root / "hanging-signer"
        signer.write_text("#!/bin/sh\ncat >/dev/null\nsleep 20\n")
        signer.chmod(0o755)
        started = time.monotonic()
        answer = self.decided(lambda repo, ids: self.fixture(repo, "config", "commit.gpgsign", "true"), f"[gpg]\n\tprogram = {signer}\n")
        self.assertTrue(answer["reason"].endswith(": the signing attempt did not finish within 10s"), answer["reason"])
        self.assertLess(time.monotonic() - started, 35)

    def missing_key(self, repo: Path, ids: dict) -> None:
        self.fixture(repo, "config", "user.signingkey", str(self.root / "absent"))

    def test_a_missing_key_leaves_the_signature_owed_unless_a_registered_key_is_found(self):
        self.assertFalse(self.decided(self.missing_key, signed=True)["available"])
        folder = self.root / "home" / ".ssh"
        folder.mkdir(parents=True, exist_ok=True)
        shutil.copy(self.root / "key", folder / "id_ed25519")
        registered = [(self.root / "key.pub").read_text()]
        answer = self.decided(self.missing_key, signed=True, registered=registered)
        self.assertEqual(answer["reason"], "a test ssh signature was produced with the key in ~/.ssh/id_ed25519")


def staged(kept: dict) -> dict:
    return {os.fsdecode(path): entry and [entry[0].decode(), entry[1].decode()] for path, entry in kept.items()}


if __name__ == "__main__":
    unittest.main()
