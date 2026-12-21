"""The Rust fix verdict, history holds and taken-out arrivals answer as main's do: the same grade, lines and
record for each verdict, the same checkout grade, and the same places in the same repositories."""
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies.remediation import DependencyAction
from stayawake.bots.security.pr import arrivals_for_fix, held
from stayawake.bots.security.pr.fix_verdict import (Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History,
                                                    HistoryHold, Remedy, checkout_clauses, checkout_of, remediation_record,
                                                    render_fix_verdict)
from stayawake.bots.security.remediation import live, oracle
from stayawake.bots.security.remediation.preserve import Preserved
from stayawake.bots.security.targets import ScanOptions
from stayawake.lib import git as gitutil
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.support.samples import joined

MARK = joined("glo", "bal[", "'!'", "]='")
PAYLOAD = joined(MARK, "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQ", "';")
CLEAN = "const config = {a: 1};\nexport default config;\n"

FIX = {"state": "prepared", "summary": "acme/app: fix prepared", "base": "main"}
HEAD_PR = {"where": "head", "name": "main", "paths": ["evil.js"], "remedy": "fix-pr"}
HEAD_LOCAL = {"where": "head", "name": "topic", "paths": ["evil.js"], "remedy": "amend"}
HEAD_PUSHED = {**HEAD_LOCAL, "on_remote": True}
BRANCH_AMEND = {"where": "branch", "name": "feature", "paths": ["a.js", "evil.js"], "remedy": "amend"}
BRANCH_PR = {"where": "branch", "name": "origin/old", "paths": ["evil.js"], "remedy": "fix-pr"}
STASH = {"where": "stash", "name": "stash@{0}", "paths": ["evil.js"], "remedy": "named-only"}
ALL_HOLDS = [HEAD_PR, BRANCH_AMEND, BRANCH_PR, STASH]
DETAIL = {"removed": 2, "stripped": 1, "still_in": ["left.js", "s.js"], "unread": ["x/y.js"], "reasons": ["it\nbroke"],
          "notes": ["could not remove 1 file(s)", "took 1 confirmed file(s) out of your staged changes"]}
KEPT = [{"package": "evil-pkg@1.0.0", "command": "npm uninstall evil-pkg"}, {"package": "bad@2", "command": None}]
VERDICTS = [
    {"checkout": "clean"},
    {"checkout": "cleaned", "checkout_detail": {"removed": 3}},
    {"checkout": "cleaned", "checkout_detail": {"removed": 3, "stripped": 2}},
    {"checkout": "cleaned", "history": {"holds": ALL_HOLDS}},
    {"checkout": "clean", "history": {"holds": [HEAD_LOCAL, HEAD_PUSHED]}},
    {"checkout": "unread", "checkout_detail": DETAIL},
    {"checkout": "unread", "checkout_detail": {**DETAIL, "still_in": []}},
    {"checkout": "not-clean", "checkout_detail": DETAIL},
    {"checkout": "not-clean", "checkout_detail": {"reasons": ["2 of them are staged"]}},
    {"checkout": "clean", "history": {"unread": "git could not run"}},
    {"checkout": "clean", "history": {"merges_left_unchecked": "2 merge commits were not checked"}},
    {"checkout": "clean", "arrivals": {"files": ["side.js", "other.md"]}},
    {"checkout": "cleaned", "checkout_detail": {"removed": 1, "stripped": 1}, "arrivals": {"first_commits": ["abc123"]}},
    {"checkout": "cleaned", "history": {"holds": [HEAD_PR]}, "arrivals": {"unread_records": ["/state/a.json"]}},
    {"checkout": "clean", "arrivals": {"not_saved": True, "unread": ["every copy of x"]}},
    {"checkout": "clean", "arrivals": {"take_out": [["a.js", "b" * 40, ["c" * 40]]],
                                       "taken_out_held": [HEAD_PR, BRANCH_AMEND, STASH]}},
    {"checkout": "clean", "kept_packages": KEPT},
    {"checkout": "clean", "kept_packages": [{"package": f"p{n}", "command": f"npm rm p{n}"} for n in range(12)]},
    {"checkout": "clean", "base_fix": {**FIX, "state": "nothing-to-fix"}, "history": {"holds": [HEAD_PR, BRANCH_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "suspicious-only"}, "arrivals": {"taken_out_held": [BRANCH_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "branch": "security/auto-clean"}, "history": {"holds": [HEAD_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "branch": "security/auto-clean", "published": True}, "history": {"holds": [HEAD_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "pr-opened", "branch": "security/auto-clean", "pull_request": 7,
                                       "remediation": "pr", "pull_request_url": "https://example.test/pr/7"},
     "history": {"holds": [HEAD_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "partial", "branch": "security/auto-clean", "blocked_by": ["history"]}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "manual"}, "history": {"holds": [BRANCH_PR]}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "aborted"}},
    {"checkout": "clean", "base_fix": {**FIX, "state": "pr-failed", "branch": "security/auto-clean", "remediation": "patch",
                                       "cause": "no-credential"}},
    {"checkout": "clean", "repository": "", "removed": ["evil.js", "b\x1bad.js"], "review": ["look at ci.yml", "  "],
     "preserved": {"branch": "saw/uncommitted-1", "files": 2, "withheld": 1}, "decisions": [{"path": "a.js", "decision": "keep"}]},
    {"checkout": "clean", "preserved": {"reason": "no identity", "blocked": True, "unsaved": 1, "unread": 2}},
]


def _sample(content, path, payload, allowlist, opts, is_symlink=False):
    """The judge both sides share: confirms content carrying the payload sample."""
    return "payload" if MARK.encode() in content else None


def _hold(raw: dict) -> HistoryHold:
    return HistoryHold(raw["where"], raw["name"], tuple(raw["paths"]), Remedy(raw["remedy"]), raw.get("on_remote", False))


def _hold_json(hold: HistoryHold) -> dict:
    return {"where": hold.where, "name": hold.name, "paths": list(hold.paths), "remedy": hold.remedy.value, "on_remote": hold.on_remote}


def _history_json(history: History) -> dict:
    return {"holds": [_hold_json(h) for h in history.holds], "unread": history.unread,
            "merges_left_unchecked": history.merges_left_unchecked}


def _arrivals_json(found: Arrivals) -> dict:
    return {"files": list(found.files), "first_commits": list(found.first_commits), "unread": list(found.unread),
            "unread_records": list(found.unread_records), "take_out": [[p, b, list(f)] for p, b, f in found.take_out],
            "taken_out_held": [_hold_json(h) for h in found.taken_out_held], "not_saved": found.not_saved}


def _verdict(raw: dict) -> FixVerdict:
    fix = raw["base_fix"]
    found, history, detail = raw.get("arrivals", {}), raw.get("history", {}), raw.get("checkout_detail", {})
    return FixVerdict(
        repository=raw["repository"],
        base_fix=BaseFix(BaseState(fix["state"]), fix["summary"], fix.get("base", ""), fix.get("branch", ""), fix.get("pull_request"),
                         fix.get("published", False), fix.get("remediation", ""), fix.get("cause", ""), fix.get("pull_request_url", ""),
                         tuple(fix.get("blocked_by", ()))),
        checkout=Checkout(raw["checkout"]),
        history=History(tuple(_hold(h) for h in history.get("holds", ())), history.get("unread", ""),
                        history.get("merges_left_unchecked", "")),
        checkout_detail=CheckoutDetail(detail.get("removed", 0), detail.get("stripped", 0), tuple(detail.get("still_in", ())),
                                       tuple(detail.get("unread", ())), tuple(detail.get("reasons", ())), tuple(detail.get("notes", ()))),
        arrivals=Arrivals(tuple(found.get("files", ())), tuple(found.get("first_commits", ())), tuple(found.get("unread", ())),
                          tuple(found.get("unread_records", ())), tuple((p, b, tuple(f)) for p, b, f in found.get("take_out", ())),
                          tuple(_hold(h) for h in found.get("taken_out_held", ())), found.get("not_saved", False)),
        kept_packages=tuple(DependencyAction(k["package"], k["command"]) for k in raw.get("kept_packages", ())),
        removed=tuple(raw.get("removed", ())), preserved=Preserved(**raw.get("preserved", {})), review=tuple(raw.get("review", ())))


def _checkout_result(raw: dict) -> live.CheckoutResult:
    removed = live.LiveResult(**{key: list(raw.get(key, [])) for key in ("removed", "stripped", "unread", "refused")})
    return live.CheckoutResult(confirmed=raw.get("confirmed", 0), left_alone=list(raw.get("left_alone", [])), removed=removed,
                               kept=Preserved(**raw.get("kept", {})), scan_error=raw.get("scan_error", ""), failure=raw.get("failure", ""),
                               staged=list(raw.get("staged", [])), unstaged=list(raw.get("unstaged", [])),
                               index_unread=raw.get("index_unread", ""), settings_left=list(raw.get("settings_left", [])),
                               copies_removed=list(raw.get("copies_removed", [])), copies_left=list(raw.get("copies_left", [])))


CHECKOUTS = [
    {},
    {"confirmed": 2, "removed": ["a.js", "b.js"], "stripped": ["c.js"]},
    {"confirmed": 1, "scan_error": "scan stopped"},
    {"confirmed": 1, "removed": ["a.js"], "unread": ["gone.js"]},
    {"confirmed": 1, "index_unread": "index locked"},
    {"confirmed": 1, "left_alone": ["a.js"], "refused": ["b.js", "a.js"], "staged": ["s.js"]},
    {"confirmed": 1, "failure": "could not write", "settings_left": ["core.hooksPath was left"]},
    {"confirmed": 1, "kept": {"reason": "no identity", "blocked": True}},
    {"confirmed": 1, "kept": {"branch": "saw/uncommitted-1", "files": 3, "withheld": 1, "unsaved": 2}},
    {"unstaged": ["u.js"], "copies_removed": ["k1", "k2"], "copies_left": ["k3"]},
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class FixVerdictMatchesMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-act", "fix_verdict_probe")

    def ask(self, request: dict) -> dict:
        done = subprocess.run([str(self.probe)], input=json.dumps(request), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def ask_git(self, repo: Path, request: dict) -> dict:
        folders = {name: str(self.owned(self.root / f"probe-{name}")) for name in ("hooks", "neutral")}
        for folder in folders.values():
            os.makedirs(folder, exist_ok=True)
        return self.ask({**request, **folders, "repo": str(repo), "env": dict(os.environ)})

    def test_each_verdict_grades_renders_and_records_as_main(self):
        for number, case in enumerate(VERDICTS):
            raw = {"repository": "acme/app", "base_fix": FIX, **case}
            verdict, decisions = _verdict(raw), case.get("decisions", [])
            main = {"grade": verdict.grade.name.title().replace("_", ""), "needs_review": verdict.needs_review,
                    "acted": verdict.checkout is not Checkout.CLEAN or bool(verdict.base_fix.branch),
                    "plain": render_fix_verdict(verdict), "detailed": render_fix_verdict(verdict, True),
                    "record": remediation_record("fallback/repo", verdict, decisions),
                    "clauses": checkout_clauses(verdict.checkout, verdict.checkout_detail)}
            with self.subTest(number=number):
                self.assertEqual(self.ask({"op": "verdict", "verdict": raw, "decisions": decisions}), main)

    def test_a_run_that_stopped_records_a_failure_as_main(self):
        decisions = [{"path": "a.js"}]
        self.assertEqual(self.ask({"op": "verdict", "verdict": None, "decisions": decisions})["record"],
                         remediation_record("fallback/repo", None, decisions))

    def test_each_checkout_pass_grades_as_main(self):
        for number, raw in enumerate(CHECKOUTS):
            state, detail = checkout_of(_checkout_result(raw))
            main = {"state": state.value, "removed": detail.removed, "stripped": detail.stripped, "still_in": list(detail.still_in),
                    "unread": list(detail.unread), "reasons": list(detail.reasons), "notes": list(detail.notes),
                    "clauses": checkout_clauses(state, detail)}
            with self.subTest(number=number):
                self.assertEqual(self.ask({"op": "checkout", "result": raw}), main)

    def history_repo(self, name: str) -> Path:
        """A repository whose main, fix branch, feature branches, stash and pushed topic each hold the payload."""
        repo = self.new_repo(name)
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "evil.js", CLEAN + PAYLOAD + "\n")
        self.commit(repo, "init")
        self.git(repo, "branch", "security/auto-clean")
        self.git(repo, "checkout", "-q", "-b", "feature")
        self.write(repo, "a.js", PAYLOAD + "\n")
        self.git(repo, "update-ref", "refs/remotes/origin/feature", self.commit(repo, "feature"))
        self.write(repo, "b.js", PAYLOAD + "\n")
        self.commit(repo, "local feature")
        self.git(repo, "checkout", "-q", "-b", "topic", "main")
        self.write(repo, "evil.js", PAYLOAD + "\n// topic\n")
        self.git(repo, "update-ref", "refs/remotes/origin/topic", self.commit(repo, "topic"))
        self.git(repo, "checkout", "-q", "main")
        self.write(repo, "evil.js", CLEAN)
        self.git(repo, "stash", "push", "-q")
        self.write(repo, "a.js", PAYLOAD + "\n")
        self.git(repo, "add", "a.js")
        self.git(repo, "stash", "push", "-q")
        self.git(repo, "rm", "-q", "evil.js")
        self.commit(repo, "clear")
        return repo

    def main_history(self, repo: Path, paths, baseref: str, fix_branch: str) -> dict:
        with mock.patch.object(live, "content_confirms", _sample), mock.patch.object(oracle, "content_confirms", _sample):
            return _history_json(held.history_holds(repo, paths, baseref, {}, [], ScanOptions(), fix_branch=fix_branch))

    def test_history_holds_name_the_same_places_as_main(self):
        repo = self.history_repo("history")
        cases = [("main", "security/auto-clean", "main"), ("main", "", "main"), ("feature", "", "main"), ("topic", "", "main"),
                 ("security/auto-clean", "", "main"),
                 ("main", "", "no-such-ref"), ("main", "", "")]
        seen = set()
        for number, (on, fix_branch, baseref) in enumerate(cases):
            self.git(repo, "checkout", "-q", on)
            for paths in (["evil.js", "a.js", "b.js"], ["evil.js"], []):
                main = self.main_history(repo, paths, baseref, fix_branch)
                rust = self.ask_git(repo, {"op": "history", "paths": paths, "baseref": baseref, "fix_branch": fix_branch})
                seen.update((h["where"], h["name"], h["remedy"], h["on_remote"], len(h["paths"])) for h in main["holds"])
                with self.subTest(number=number, paths=paths):
                    self.assertEqual(rust, main)
        self.assertLessEqual({("head", "topic", "amend", True, 1), ("head", "feature", "amend", False, 3),
                              ("branch", "feature", "amend", False, 3), ("head", "security/auto-clean", "fix-pr", False, 1),
                              ("branch", "security/auto-clean", "fix-pr", False, 1), ("stash", "stash@{0}", "named-only", False, 1),
                              ("stash", "stash@{1}", "named-only", False, 1)}, seen)
        self.git(repo, "checkout", "-q", "--detach", "topic")
        main = self.main_history(repo, ["evil.js"], "main", "")
        self.assertEqual(self.ask_git(repo, {"op": "history", "paths": ["evil.js"], "baseref": "main", "fix_branch": ""}), main)
        self.assertEqual(main["holds"][0]["name"], "HEAD")

    def test_a_stored_blob_git_cannot_read_leaves_the_history_unread_as_main(self):
        repo = self.new_repo("unreadable")
        self.write(repo, "evil.js", CLEAN + PAYLOAD + "\n")
        self.commit(repo, "init")
        blob = self.git(repo, "rev-parse", "HEAD:evil.js").strip()
        (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        main = self.main_history(repo, ["evil.js"], "main", "")
        self.assertEqual(main["unread"], "git could not read evil.js in a stored version")
        self.assertEqual(self.ask_git(repo, {"op": "history", "paths": ["evil.js"], "baseref": "main", "fix_branch": ""}), main)
        with mock.patch.object(live, "content_confirms", _sample), mock.patch.object(oracle, "content_confirms", _sample):
            with self.assertRaises(gitutil.Unread) as missed:
                arrivals_for_fix._confirmed_versions(repo, "evil.js", live.StoredContent(repo, {}, [], ScanOptions()))
        self.assertEqual(self.ask_git(repo, {"op": "confirmed", "path": "evil.js", "baseref": "", "fix_branch": ""}),
                         {"unread": missed.exception.subject})

    def test_a_tag_named_like_the_branch_names_the_same_places_as_main(self):
        repo = self.history_repo("tagged")
        self.git(repo, "tag", "topic", "main")
        self.git(repo, "tag", "feature", "main")
        for on in ("topic", "feature"):
            self.git(repo, "checkout", "-q", on)
            main = self.main_history(repo, ["evil.js", "a.js", "b.js"], "main", "")
            self.assertEqual(main["holds"][0]["name"], on)
            with self.subTest(on=on):
                self.assertEqual(self.ask_git(repo, {"op": "history", "paths": ["evil.js", "a.js", "b.js"], "baseref": "main",
                                                     "fix_branch": ""}), main)

    def test_named_versions_are_found_where_main_finds_them(self):
        repo = self.history_repo("versions")
        evil = self.git(repo, "rev-parse", "main~1:evil.js").strip()
        topic = self.git(repo, "rev-parse", "topic:evil.js").strip()
        for versions in ({"evil.js": [evil]}, {"evil.js": [topic], "a.js": []}, {"evil.js": [evil, topic]}, {}):
            main = _history_json(held.versions_held(repo, {p: set(ids) for p, ids in versions.items()}, "main"))
            with self.subTest(versions=versions):
                self.assertEqual(self.ask_git(repo, {"op": "versions", "versions": versions, "baseref": "main", "fix_branch": ""}), main)

    def test_taken_out_holds_keep_what_came_from_the_delivery_as_main(self):
        repo = self.history_repo("delivered")
        added = self.rev(repo, "main~1")
        topic = self.rev(repo, "topic")
        holds = [HEAD_PR, {**HEAD_PR, "where": "branch", "name": "topic"}, {**BRANCH_PR, "name": "origin/topic"}, STASH]
        for forms in ([added], [topic], ["f" * 40], []):
            forms_at = {"evil.js": forms}
            main = [_hold_json(h) for h in arrivals_for_fix._delivered_holds(repo, [_hold(h) for h in holds],
                                                                              {p: set(f) for p, f in forms_at.items()})]
            with self.subTest(forms=forms):
                self.assertEqual(self.ask_git(repo, {"op": "delivered", "holds": holds, "forms_at": forms_at}), main)

    def test_confirmed_versions_walk_the_same_commits_as_main(self):
        repo = self.history_repo("confirmed")
        for path in ("evil.js", "a.js", "README.md", "absent.js"):
            with mock.patch.object(live, "content_confirms", _sample), mock.patch.object(oracle, "content_confirms", _sample):
                try:
                    main = {"commits": arrivals_for_fix._confirmed_versions(
                        repo, path, live.StoredContent(repo, {}, [], ScanOptions()))}
                except gitutil.Unread as missed:
                    main = {"unread": missed.subject}
            with self.subTest(path=path):
                self.assertEqual(self.ask_git(repo, {"op": "confirmed", "path": path, "baseref": "", "fix_branch": ""}), main)

    def test_taken_out_versions_settle_the_arrivals_as_main(self):
        repo = self.history_repo("settled")
        blob, added = self.git(repo, "rev-parse", "main~1:evil.js").strip(), self.rev(repo, "main~1")
        answers = [{"files": ["side.js"], "unread": ["abc"], "taken": [["evil.js", blob, [added]], ["evil.js", blob, [added]]]},
                   {"first_commits": ["0123456789ab"], "whole": False, "unread_records": ["/r.json"], "not_saved": True},
                   {"first_commits": ["0123456789ab"], "whole": True, "taken": [["a.js", "e" * 40, ["f" * 40]]]}]
        for number, given in enumerate(answers):
            taken = [(p, b, tuple(f)) for p, b, f in given.get("taken", [])]
            versions, forms_at = {}, {}
            for path, blob_id, forms in taken:
                versions.setdefault(path, set()).add(blob_id)
                forms_at.setdefault(path, set()).update(forms)
            stored = held.versions_held(repo, versions, "main")
            whole = given.get("whole", True) if given.get("first_commits") else True
            first = given.get("first_commits", [])
            main = Arrivals(tuple(given.get("files", ())), tuple(first) if whole else (),
                            tuple([*given.get("unread", []), *([] if whole else first), *([stored.unread] if stored.unread else [])]),
                            tuple(given.get("unread_records", ())), tuple(sorted(set(taken))),
                            arrivals_for_fix._delivered_holds(repo, stored.holds, forms_at), given.get("not_saved", False))
            with self.subTest(number=number):
                self.assertEqual(self.ask_git(repo, {"op": "settled", "answers": given, "baseref": "main", "fix_branch": ""}),
                                 _arrivals_json(main))


if __name__ == "__main__":
    unittest.main()
