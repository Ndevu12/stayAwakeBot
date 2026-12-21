"""The repair plan of `saw fix amend` matches main: the same repositories give the same content targets,
removals, purges, substitutes, operator items, refusals and refs left reaching the payload. Both sides
judge a version by one sample marker."""
import dataclasses
import json
import os
import random
import shutil
import string
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security.models import Finding, Severity
from stayawake.bots.security.pr import amend
from stayawake.bots.security.remediation import delivery, oracle
from stayawake.bots.security.signatures import load_signatures
from stayawake.lib import git as gitutil
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

WHEN = "1700000000 +0100"
FIXED = {"GIT_AUTHOR_NAME": "Ada", "GIT_AUTHOR_EMAIL": "ada@example.test", "GIT_AUTHOR_DATE": WHEN,
         "GIT_COMMITTER_NAME": "Ada", "GIT_COMMITTER_EMAIL": "ada@example.test", "GIT_COMMITTER_DATE": WHEN}
MARK = "".join(reversed("'=]'!'[labolg"))
BANG = "{}bal['!']=".format("glo")
_PICK = random.Random(7)
LOADER = BANG + "'" + "".join(_PICK.choice(string.ascii_letters + string.digits + "+/") for _ in range(220)) + "';"
SHIM = "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n\n"
SEAMED = SHIM + "export default config;" + " " * 20 + LOADER + "\n"
CLEAN = "const config = {a: 1};\nexport default config;\n"
MARKERS = "node_modules\nconfig.bat\n/.gitignore\ntemp_auto" + "_push.bat\n"


def payload(name: str) -> str:
    return f"{MARK}{name}aGVsbG8gd29ybGQ';\n"


def finding(path, category="worm", remediation="manual", confidence="confirmed", commit_sha=None, related=(),
            advisory=False):
    return {"path": path, "category": category, "remediation": remediation, "confidence": confidence,
            "commit_sha": commit_sha, "related_paths": list(related), "advisory_only": advisory}


def as_finding(given: dict) -> Finding:
    return Finding("payload", given["category"], Severity.CRITICAL, given["path"], "payload",
                   remediation=given["remediation"], confidence=given["confidence"], commit_sha=given["commit_sha"],
                   related_paths=tuple(given["related_paths"]), advisory_only=given["advisory_only"])


def scheduled(step) -> object:
    try:
        return step()
    except gitutil.Unread as missed:
        return {"unread": missed.subject}
    except amend._DeliveryGone as gone:
        return {"gone": gone.path}


def shown_items(items) -> list:
    out = []
    for item in items:
        shown = dataclasses.asdict(item)
        shown["preview"] = item.preview.hex()
        shown["arrived_with_removed"] = list(item.arrived_with_removed)
        shown["restore_candidate"] = list(item.restore_candidate) if item.restore_candidate else None
        out.append(shown)
    return out


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendRepairPlanMatchesMain(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-act", "amend_repair_plan_probe")

    def git(self, repo: Path, *args: str) -> str:
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True,
                              env={**os.environ, **FIXED}, timeout=120)
        return done.stdout.decode().strip()

    def commit(self, repo: Path, name: str, files: dict, gone=()) -> str:
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text)
        for rel in gone:
            (repo / rel).unlink()
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", name)
        return self.git(repo, "rev-parse", "HEAD")

    def build(self) -> tuple[Path, dict]:
        """A payload removed in place, whole files, a copy at another path, a branch, an evil merge, a
        clean earlier version, a ref only a tag holds, and a checkout of a branch with changes."""
        repo = self.root / "repo"
        self.git(self.root, "init", "-q", "-b", "main", str(repo))
        for key, value in (("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        ids = {"A": self.commit(repo, "A", {"readme.md": "hello\n", "keep.js": "const a = 1;\n", "app.config.mjs": CLEAN,
                                            ".gitignore": "keep\n", "old.txt": "old\n"})}
        ids["B"] = self.commit(repo, "B", {"evil.txt": payload("evil"), "copy/evil.txt": payload("evil"), "keep.js": payload("keep")})
        self.git(repo, "branch", "feature")
        ids["C"] = self.commit(repo, "C", {"readme.md": "two\n", "keep.js": "const a = 2;\n"})
        ids["D"] = self.commit(repo, "D", {"keep.js": payload("keep2"), "app.config.mjs": SEAMED, ".gitignore": MARKERS,
                                           "held.txt": payload("held")})
        self.git(repo, "checkout", "-q", "feature")
        ids["F"] = self.commit(repo, "F", {"lib.js": payload("feature")})
        self.git(repo, "checkout", "-q", "-b", "side", "main")
        ids["S"] = self.commit(repo, "S", {"merged.txt": payload("merged"), "inner.txt": "inner\n"})
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
        ids["M"] = self.git(repo, "rev-parse", "HEAD")
        self.git(repo, "branch", "-D", "side")
        ids["N"] = self.commit(repo, "N", {"notes.md": "n\n"})
        self.git(repo, "checkout", "-q", "-b", "gone")
        ids["T"] = self.commit(repo, "T", {"tagged.txt": payload("tagged")})
        self.git(repo, "tag", "t1")
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "branch", "-D", "gone")
        self.git(repo, "worktree", "add", "-q", str(self.root / "wt"), "feature")
        (self.root / "wt" / "untracked.txt").write_text("work\n")
        for name, commit, path in (("evil", "B", "evil.txt"), ("keep", "B", "keep.js"), ("keep2", "D", "keep.js"),
                                   ("clean2", "C", "keep.js"), ("feature", "F", "lib.js"), ("tagged", "T", "tagged.txt"),
                                   ("inner", "S", "inner.txt"), ("merged", "S", "merged.txt")):
            ids[name] = self.git(repo, "rev-parse", f"{ids[commit]}:{path}")
        return repo, ids

    def by_rust(self, request: dict) -> object:
        request = {"mark": MARK, **request, "empty_hooks": str(self.root / "hooks"),
                   "neutral": str(self.root / "neutral" / "dir")}
        done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True,
                              check=True, timeout=120)
        return json.loads(done.stdout)

    def blob_text(self, repo: Path, commit: str, path: str) -> str | None:
        found = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"], capture_output=True)
        return found.stdout.decode() if found.returncode == 0 else None

    def survives(self, repo: Path, unjudged=()):
        def judge(commit, path):
            if path in unjudged:
                return oracle.READ_ERROR
            return "carries" if MARK in (self.blob_text(repo, commit, path) or "") else None
        return judge

    def same(self, request: dict, main, unread=None):
        """Assert the probe answers a request as main did."""
        with self.subTest(op=request["op"], request={k: v for k, v in request.items() if k not in ("op", "repo")}):
            self.assertEqual(self.by_rust(request), {"answer": main, "unread": unread or []})

    def patched(self):
        judge = lambda content, *_a: MARK.encode() in content or BANG.encode() in content
        return mock.patch.object(oracle, "content_confirms", judge), mock.patch.object(oracle, "payload_matchers", lambda s: s)

    def test_content_targets_foreign_and_unhandled_findings(self):
        repo, ids = self.build()
        signatures = load_signatures()
        given = [finding("app.config.mjs", "code-loader"), finding(".gitignore", "git-marker"),
                 finding("evil.txt", remediation="remove-file"), finding("keep.js"), finding("app.config.mjs", "code-loader"),
                 finding("readme.md", "code-loader"), finding("missing.mjs", "code-loader"),
                 finding("held.txt", "code-loader", advisory=True), finding("app.config.mjs", "code-loader", commit_sha=ids["D"]),
                 finding("notes.md", "worm", remediation="report"), finding("lib.js", commit_sha=ids["F"], related=["lib.js"]),
                 finding("old.txt", "git-marker", confidence="heuristic")]
        scan = SimpleNamespace(findings=[as_finding(f) for f in given])
        unread: list = []
        targets = amend._content_targets(repo, scan, signatures, unread)
        self.assertEqual(sorted(t.finding.path for t in targets), [".gitignore", "app.config.mjs"])
        self.same({"op": "content_targets", "repo": str(repo), "findings": given},
                  [[t.finding.path, t.cleaned] for t in targets], unread)
        self.same({"op": "foreign_targets", "repo": str(repo), "findings": given}, amend._foreign_targets(scan))
        cleaned = {t.finding.path: t.cleaned for t in targets}
        for revert, remove, head in (([], [], {}), (["keep.js"], ["evil.txt"], cleaned), (["missing.mjs"], [], {"app.config.mjs": SEAMED})):
            main = amend._unhandled_confirmed(scan, signatures, set(revert), head, set(remove))
            self.same({"op": "unhandled_confirmed", "repo": str(repo), "findings": given, "revert": revert, "remove": remove,
                       "cleaned_head": head}, main)

    def test_code_loader_paths_of_a_commit_finding(self):
        repo, ids = self.build()
        signatures = load_signatures()
        self.commit(repo, "E", {"second.config.mjs": SEAMED, "both.config.mjs": SEAMED.replace("export", MARK + "export")})
        head = self.git(repo, "rev-parse", "HEAD")
        given = [finding("app.config.mjs", "code-loader", commit_sha=ids["D"], related=["app.config.mjs", "keep.js", "absent.mjs"]),
                 finding("second.config.mjs", "code-loader", commit_sha=head, related=["second.config.mjs", "both.config.mjs", "app.config.mjs"]),
                 finding("app.config.mjs", "code-loader"), finding("keep.js"), finding("second.config.mjs", "code-loader"),
                 finding("both.config.mjs", "code-loader"), finding("absent.mjs", "code-loader")]
        scan = SimpleNamespace(findings=[as_finding(f) for f in given])
        confirms, matchers = self.patched()
        for already in ([], ["second.config.mjs"]):
            unread: list = []
            with confirms, matchers:
                main = [p for p, _c, _r in amend._predates_content_targets(repo, scan, signatures, None, None, set(already), unread)]
            if not already:
                self.assertIn("app.config.mjs", main)
            self.same({"op": "predates_content_targets", "repo": str(repo), "findings": given, "already": already,
                       "triggers": [BANG]}, main, unread)

    def test_removals_and_what_the_delivered_branches_dropped(self):
        repo, ids = self.build()
        for path, treeish in (("evil.txt", "HEAD"), ("keep.js", ids["B"]), ("absent.txt", "HEAD"), ("lib.js", ids["F"]),
                              ("evil.txt", "f" * 40)):
            remove, shas, holders = {}, set(), {}
            outcome = scheduled(lambda: amend._register_removal(repo, path, remove, shas, holders, treeish))
            self.same({"op": "register_removal", "repo": str(repo), "path": path, "treeish": treeish},
                      {"outcome": outcome, "removals": {"blobs": remove, "commits": sorted(shas),
                                                        "holders": {p: sorted(h) for p, h in holders.items()}}})
        for path, oid, delivered in (("evil.txt", ids["evil"], [ids["B"]]), ("evil.txt", ids["evil"], [ids["C"]]),
                                     ("tagged.txt", ids["tagged"], [ids["T"]]), ("evil.txt", ids["evil"], ["f" * 40]),
                                     ("keep.js", ids["keep2"], [ids["C"], ids["A"]]), ("keep.js", ids["keep"], [])):
            remove, shas, holders = {}, set(), {}
            outcome = scheduled(lambda: amend._register_blob_removal(repo, path, oid, remove, shas, holders, tuple(delivered)))
            self.same({"op": "register_blob_removal", "repo": str(repo), "path": path, "oid": oid, "delivered_in": delivered},
                      {"outcome": outcome, "removals": {"blobs": remove, "commits": sorted(shas),
                                                        "holders": {p: sorted(h) for p, h in holders.items()}}})
        replacements = {ids["B"]: ["evil.txt"], ids["F"]: ["lib.js"]}
        for reach, purge in (([ids["B"]], None), ([ids["F"], ids["D"]], {"keep.js": [ids["D"]]}), ([], {"x": [ids["A"]]})):
            main = amend._delivered_removals({sha: SimpleNamespace(removed=removed) for sha, removed in replacements.items()},
                                             set(reach), {"held.txt": {ids["D"]}, "copy/evil.txt": {ids["B"]}},
                                             {p: set(h) for p, h in purge.items()} if purge is not None else None)
            request = {"op": "delivered_removals", "repo": str(repo), "replacements": replacements, "reach": reach,
                       "remove_holders": {"held.txt": [ids["D"]], "copy/evil.txt": [ids["B"]]}}
            self.same({**request, **({"purge_holders": purge} if purge is not None else {})}, sorted(main))

    def test_purges_merge_files_and_operator_removals(self):
        repo, ids = self.build()
        for path, unjudged in (("keep.js", ()), ("keep.js", ("keep.js",)), ("readme.md", ()), ("absent.txt", ())):
            survives = self.survives(repo, unjudged)
            carriers = scheduled(lambda: amend._purge_carriers(repo, path, survives))
            self.same({"op": "purge_carriers", "repo": str(repo), "path": path, "unjudged": list(unjudged)},
                      sorted(carriers) if isinstance(carriers, set) else carriers)
            purge, shas, holders = set(), set(), {}
            outcome = scheduled(lambda: amend._register_purge(repo, path, purge, shas, survives, holders))
            self.same({"op": "register_purge", "repo": str(repo), "path": path, "unjudged": list(unjudged)},
                      {"outcome": outcome, "purges": {"paths": sorted(purge), "commits": sorted(shas)},
                       "holders": {p: sorted(h) for p, h in holders.items()}})
        for merge, path in ((ids["M"], "merged.txt"), (ids["M"], "inner.txt"), (ids["M"], "absent.txt"), (ids["S"], "inner.txt"),
                            ("f" * 40, "merged.txt")):
            purge, shas, taken, taken_shas, taken_holders = set(), set(), {}, set(), {}
            done = scheduled(lambda: amend._register_merge_file_removal(repo, merge, path, self.survives(repo), purge, shas,
                                                                        taken, taken_shas, taken_holders))
            outcome, own = (done if isinstance(done, tuple) else (done, False))
            self.same({"op": "register_merge_file_removal", "repo": str(repo), "merge": merge, "path": path},
                      {"outcome": outcome, "own": own, "purges": {"paths": sorted(purge), "commits": sorted(shas)},
                       "taken": {"blobs": taken, "commits": sorted(taken_shas),
                                 "holders": {p: sorted(h) for p, h in taken_holders.items()}}})
        for path, treeish in (("keep.js", "HEAD"), ("evil.txt", ids["B"]), ("absent.txt", "HEAD")):
            remove, shas, holders, purge, purge_shas, purge_holders = {}, set(), {}, set(), set(), {}
            outcome = scheduled(lambda: amend._register_operator_removal(repo, path, remove, shas, holders, purge, purge_shas,
                                                                         self.survives(repo), treeish, purge_holders))
            self.same({"op": "register_operator_removal", "repo": str(repo), "path": path, "treeish": treeish},
                      {"outcome": outcome, "removals": {"blobs": remove, "commits": sorted(shas),
                                                        "holders": {p: sorted(h) for p, h in holders.items()}},
                       "purges": {"paths": sorted(purge), "commits": sorted(purge_shas)},
                       "holders": {p: sorted(h) for p, h in purge_holders.items()}})
        for path in ("keep.js", "readme.md"):
            main = scheduled(lambda: amend._carrying_commits(repo, path, lambda text: MARK in text))
            self.same({"op": "carrying_commits", "repo": str(repo), "path": path}, main)

    def test_clean_ancestors_substitutes_and_supplied_files(self):
        repo, ids = self.build()
        for path, unjudged in (("keep.js", ()), ("evil.txt", ()), ("keep.js", ("keep.js",)), ("absent.txt", ())):
            found = scheduled(lambda: amend._clean_ancestor(repo, path, self.survives(repo, unjudged)))
            self.same({"op": "clean_ancestor", "repo": str(repo), "path": path, "unjudged": list(unjudged)},
                      [list(found[0]), found[1], found[2]] if isinstance(found, tuple) else found)
        for path, treeish in (("keep.js", "HEAD"), ("evil.txt", ids["B"]), ("absent.txt", "HEAD"), ("keep.js", ids["C"])):
            substitute, shas, holders = {}, set(), {}
            outcome = scheduled(lambda: amend._register_substitute(repo, path, ("100644", ids["clean2"]), substitute, shas,
                                                                   treeish, holders))
            self.same({"op": "register_substitute", "repo": str(repo), "path": path, "treeish": treeish, "oid": ids["clean2"]},
                      {"outcome": outcome, "substitutes": {"by_path": {p: [o, list(e)] for p, (o, e) in substitute.items()},
                                                           "commits": sorted(shas)},
                       "holders": {p: sorted(h) for p, h in holders.items()}})
        confirms, matchers = self.patched()
        for path, content in (("keep.js", "const a = 3;\n"), ("keep.js", payload("supplied")), ("absent.txt", "x\n")):
            substitute, shas, holders = {}, set(), {}
            with confirms, matchers:
                outcome = scheduled(lambda: amend._register_supply(repo, path, content.encode(), substitute, shas, None, None,
                                                                   None, holders))
            self.same({"op": "register_supply", "repo": str(repo), "path": path, "content": content},
                      {"outcome": outcome, "substitutes": {"by_path": {p: [o, list(e)] for p, (o, e) in substitute.items()},
                                                           "commits": sorted(shas)},
                       "holders": {p: sorted(h) for p, h in holders.items()}})

    def test_items_put_to_the_operator(self):
        repo, ids = self.build()
        given = [finding("keep.js"), finding("evil.txt", remediation="remove-file"), finding("missing.txt"),
                 finding("keep.js"), finding("readme.md", "worm", confidence="heuristic"),
                 finding("old.txt", confidence="heuristic", advisory=True), finding("notes.md", confidence="heuristic", commit_sha=ids["N"]),
                 finding("readme.md", confidence="heuristic"), finding("held.txt", confidence="heuristic"),
                 finding("gone.txt", confidence="heuristic")]
        scan = SimpleNamespace(findings=[as_finding(f) for f in given])
        for survives in (True, False):
            unread: list = []
            main = amend._unhandled_items(repo, scan, {"keep.js", "evil.txt", "missing.txt"},
                                          self.survives(repo) if survives else None, unread=unread)
            self.same({"op": "unhandled_items", "repo": str(repo), "findings": given, "survives": survives,
                       "unhandled": ["keep.js", "evil.txt", "missing.txt"]}, shown_items(main), unread)
        unread = []
        main = amend._path_items(repo, ["merged.txt", "inner.txt", "absent.txt"], ids["M"], ids["M"][:12], unread=unread,
                                 commit=ids["M"])
        self.same({"op": "path_items", "repo": str(repo), "paths": ["merged.txt", "inner.txt", "absent.txt"],
                   "treeish": ids["M"], "introduced_by": ids["M"][:12], "commit": ids["M"]}, shown_items(main), unread)
        for taken, origin in (([], delivery.Origin(ids["B"], ("evil.txt",), False)), (["held.txt"], delivery.Origin("", (), True))):
            unread = []
            main = amend._uncertain_items(repo, scan, set(taken), lambda _p: origin, unread=unread)
            self.same({"op": "uncertain_items", "repo": str(repo), "findings": given, "taken": taken,
                       "origin_commit": origin.commit, "origin_payloads": list(origin.payloads),
                       "origin_unread": origin.unread}, shown_items(main), unread)

    def test_an_unreadable_version_is_named_unread(self):
        repo, ids = self.build()
        loose = repo / ".git" / "objects" / ids["keep2"][:2] / ids["keep2"][2:]
        loose.unlink()
        given = [finding("keep.js", "code-loader")]
        unread: list = []
        main = amend._content_targets(repo, SimpleNamespace(findings=[as_finding(f) for f in given]), load_signatures(), unread)
        self.assertEqual(unread, ["every copy of keep.js"])
        self.same({"op": "content_targets", "repo": str(repo), "findings": given}, [], unread)
        unread = []
        main = amend._unhandled_items(repo, SimpleNamespace(findings=[as_finding(f) for f in given]), {"keep.js"},
                                      self.survives(repo), unread=unread)
        self.same({"op": "unhandled_items", "repo": str(repo), "findings": given, "survives": True, "unhandled": ["keep.js"]},
                  shown_items(main), unread)
        main = scheduled(lambda: amend._holding_a_confirmed_version(repo, "keep.js", [ids["D"]], {("keep.js", ids["keep"])}))
        self.same({"op": "holding_a_confirmed_version", "repo": str(repo), "path": "keep.js", "commits": [ids["D"]],
                   "confirmed": [["keep.js", ids["keep"]]]}, main)
        checks = [("keep.js", lambda ref, at: amend._carries_in(repo, ref, at, lambda text: MARK in text))]
        left, unsure = amend._branches_left(repo, checks, set())
        self.assertEqual(unsure, ["branch main"])
        self.same({"op": "branches_left", "repo": str(repo), "checked": ["keep.js"], "covered": []},
                  {"left": left, "unsure": unsure})

    def test_versions_carriers_and_where_they_are_held(self):
        repo, ids = self.build()
        graph = [[ids["A"], []], [ids["B"], [ids["A"]]], [ids["C"], [ids["B"]]], [ids["D"], [ids["C"]]], [ids["S"], [ids["D"]]],
                 [ids["M"], [ids["D"], ids["S"]]]]
        for plan, forms in ((graph, [ids["C"]]), (graph[3:], [ids["B"]]), (graph[4:], [ids["S"]]), (graph[3:], ["f" * 40])):
            main = amend._commits_after(repo, [(c, ps) for c, ps in plan], forms)
            self.same({"op": "commits_after", "repo": str(repo), "plan": plan, "forms": forms}, sorted(main) if main is not None else None)
        for path, holders in (("evil.txt", [ids["B"]]), ("keep.js", [ids["B"], ids["D"]]), ("absent.txt", [ids["A"]])):
            main = scheduled(lambda: amend._former_paths(repo, path, holders))
            self.same({"op": "former_paths", "repo": str(repo), "path": path, "holders": holders},
                      [list(p) for p in main] if isinstance(main, list) else main)
        main = amend._where_held(repo, [ids["N"], ids["F"]], [ids["evil"], ids["feature"], "0" * 40, ids["tagged"]], {ids["B"]: "a" * 40})
        self.same({"op": "where_held", "repo": str(repo), "tips": [ids["N"], ids["F"]],
                   "oids": [ids["evil"], ids["feature"], "0" * 40, ids["tagged"]], "original_of": {ids["B"]: "a" * 40}}, main)
        texts = [payload("keep2"), payload("keep"), "const a = 2;\n"]
        for confirmed in ([["keep.js", ids["keep2"]], ["evil.txt", ids["evil"]]], [["keep.js", "f" * 40]], []):
            check = amend._only_the_confirmed(repo, "keep.js", lambda text: MARK in text, {tuple(v) for v in confirmed})
            self.same({"op": "only_the_confirmed", "repo": str(repo), "path": "keep.js", "confirmed": confirmed, "texts": texts},
                      [check(t) for t in texts] if check is not None else None)
        commits = [ids["A"], ids["B"], ids["C"], ids["D"], ids["N"]]
        main = amend._holding_a_confirmed_version(repo, "keep.js", commits, {("keep.js", ids["keep"]), ("evil.txt", ids["evil"])})
        self.same({"op": "holding_a_confirmed_version", "repo": str(repo), "path": "keep.js", "commits": commits,
                   "confirmed": [["keep.js", ids["keep"]], ["evil.txt", ids["evil"]]]}, main)
        infected = [[ids["B"], ["evil.txt", "keep.js", "absent.txt"]], [ids["C"], ["keep.js"]], [ids["D"], ["held.txt"]]]
        for unjudged in ((), ("held.txt",)):
            unread = []
            main = amend._confirmed_deliveries(repo, {c: ps for c, ps in infected}, self.survives(repo, unjudged), unread)
            self.same({"op": "confirmed_deliveries", "repo": str(repo), "infected": infected, "unjudged": list(unjudged)},
                      {p: sorted(o) for p, o in main.items()}, unread)
        unread, deliveries = [], {}
        amend._add_version_carriers(repo, {"keep.js": {ids["keep"], ids["keep2"]}, "evil.txt": {ids["evil"]}}, deliveries, unread)
        self.same({"op": "add_version_carriers", "repo": str(repo), "proven": {"keep.js": [ids["keep"], ids["keep2"]],
                                                                             "evil.txt": [ids["evil"]]}},
                  [[c, list(ps)] for c, ps in deliveries.items()], unread)
        for path, oid in (("keep.js", ids["keep2"]), ("keep.js", "0" * 40), ("absent.txt", ids["evil"])):
            main = scheduled(lambda: amend._foreign_history(repo, path, oid))
            self.same({"op": "foreign_history", "repo": str(repo), "path": path, "oid": oid},
                      list(map(list, main)) if isinstance(main, tuple) else main)
        for treeish, path in (("HEAD", "evil.txt"), (ids["A"], "evil.txt"), ("f" * 40, "evil.txt")):
            self.same({"op": "path_at", "repo": str(repo), "treeish": treeish, "path": path}, amend._path_at(repo, treeish, path))

    def test_checkouts_branches_and_refs_left_reaching(self):
        repo, ids = self.build()
        for name in ("feature", "main", "nobody"):
            main = {n: [r.cause.value, r.detail] for n, r in amend._checkout_in_the_way(repo, name).items()}
            scratch = self.root / "scratch"
            scratch.mkdir(exist_ok=True)
            self.same({"op": "checkout_in_the_way", "repo": str(repo), "name": name, "scratch": str(scratch)}, main)
        carries = lambda text: MARK in text
        for checked, covered in ((["lib.js", "evil.txt"], ["main"]), (["lib.js", "evil.txt"], []), (["notes.md"], []), ([], [])):
            checks = [(p, lambda ref, at: amend._carries_in(repo, ref, at, carries)) for p in checked]
            left, unsure = amend._branches_left(repo, checks, set(covered))
            self.same({"op": "branches_left", "repo": str(repo), "checked": checked, "covered": covered},
                      {"left": left, "unsure": unsure})
        for oids, clean in (([ids["tagged"]], [ids["N"]]), ([ids["evil"]], [ids["N"]]), ([ids["evil"], ids["T"]], []), ([], [ids["N"]]),
                            ([ids["feature"]], [ids["N"]])):
            holding, unsure = amend._refs_still_reaching(repo, set(oids), clean)
            self.assertTrue(holding or oids != [ids["tagged"]])
            self.same({"op": "refs_still_reaching", "repo": str(repo), "oids": oids, "clean_tips": clean},
                      {"holding": holding, "unsure": unsure})

    def test_a_history_past_the_walk_bound_is_too_large(self):
        repo, ids = self.build()
        bound = {"most_path_commits": 2}
        with mock.patch.object(delivery, "MAX_PATH_HISTORY", 2):
            for path in ("keep.js", "evil.txt"):
                remove, shas, holders = {}, set(), {}
                outcome = scheduled(lambda: amend._register_removal(repo, path, remove, shas, holders, "HEAD"))
                self.same({"op": "register_removal", "repo": str(repo), "path": path, "treeish": "HEAD", **bound},
                          {"outcome": outcome, "removals": {"blobs": remove, "commits": sorted(shas),
                                                            "holders": {p: sorted(h) for p, h in holders.items()}}})
                purge, purge_shas, purge_holders = set(), set(), {}
                outcome = scheduled(lambda: amend._register_purge(repo, path, purge, purge_shas, self.survives(repo), purge_holders))
                self.same({"op": "register_purge", "repo": str(repo), "path": path, **bound},
                          {"outcome": outcome, "purges": {"paths": sorted(purge), "commits": sorted(purge_shas)},
                           "holders": {p: sorted(h) for p, h in purge_holders.items()}})
                substitute, sub_shas, sub_holders = {}, set(), {}
                outcome = scheduled(lambda: amend._register_substitute(repo, path, ("100644", ids["clean2"]), substitute, sub_shas,
                                                                       "HEAD", sub_holders))
                self.same({"op": "register_substitute", "repo": str(repo), "path": path, "treeish": "HEAD", "oid": ids["clean2"], **bound},
                          {"outcome": outcome, "substitutes": {"by_path": {p: [o, list(e)] for p, (o, e) in substitute.items()},
                                                               "commits": sorted(sub_shas)},
                           "holders": {p: sorted(h) for p, h in sub_holders.items()}})
                found = scheduled(lambda: amend._clean_ancestor(repo, path, self.survives(repo)))
                self.same({"op": "clean_ancestor", "repo": str(repo), "path": path, **bound},
                          [list(found[0]), found[1], found[2]] if isinstance(found, tuple) else found)
                self.same({"op": "carrying_commits", "repo": str(repo), "path": path, **bound},
                          scheduled(lambda: amend._carrying_commits(repo, path, lambda text: MARK in text)))
            remove, shas, holders, purge, purge_shas = {}, set(), {}, set(), set()
            outcome = scheduled(lambda: amend._register_blob_removal(repo, "keep.js", ids["keep2"], remove, shas, holders, (ids["D"],)))
            self.assertEqual(outcome, "too-large")
            self.same({"op": "register_blob_removal", "repo": str(repo), "path": "keep.js", "oid": ids["keep2"],
                       "delivered_in": [ids["D"]], **bound},
                      {"outcome": outcome, "removals": {"blobs": remove, "commits": sorted(shas), "holders": {}}})
            unread, deliveries = [], {}
            amend._add_version_carriers(repo, {"keep.js": {ids["keep2"]}, "evil.txt": {ids["evil"]}}, deliveries, unread)
            self.assertIn("every copy of keep.js", unread)
            self.same({"op": "add_version_carriers", "repo": str(repo), "proven": {"keep.js": [ids["keep2"]], "evil.txt": [ids["evil"]]},
                       **bound}, [[c, list(ps)] for c, ps in deliveries.items()], unread)

    def test_supplied_content_git_cannot_store_is_unwritable(self):
        repo, _ids = self.build()
        folders = [Path(at) for at, _dirs, _files in os.walk(repo / ".git" / "objects")]
        for folder in folders:
            folder.chmod(0o555)
        self.addCleanup(lambda: [folder.chmod(0o755) for folder in folders])
        confirms, matchers = self.patched()
        substitute, shas, holders = {}, set(), {}
        with confirms, matchers:
            outcome = scheduled(lambda: amend._register_supply(repo, "keep.js", b"const a = 4;\n", substitute, shas, None, None, None, holders))
        self.assertEqual(outcome, "unwritable")
        self.same({"op": "register_supply", "repo": str(repo), "path": "keep.js", "content": "const a = 4;\n"},
                  {"outcome": outcome, "substitutes": {"by_path": {}, "commits": []}, "holders": {}})

    def test_a_spent_ref_walk_names_the_refs_left_unread(self):
        repo, ids = self.build()
        tree = self.git(repo, "rev-parse", "HEAD^{tree}")
        lost = self.git(repo, "commit-tree", "-p", ids["N"], "-m", "lost", tree)
        self.git(repo, "update-ref", "refs/heads/lost", lost)
        (repo / ".git" / "objects" / lost[:2] / lost[2:]).unlink()
        for spent in (False, True):
            with mock.patch.object(amend, "LOCAL_TIMEOUT", -1 if spent else amend.LOCAL_TIMEOUT):
                holding, unsure = amend._refs_still_reaching(repo, {ids["tagged"]}, [ids["N"]])
            self.assertTrue(any("more refs" in subject for subject in unsure) == spent and unsure)
            self.same({"op": "refs_still_reaching", "repo": str(repo), "oids": [ids["tagged"]], "clean_tips": [ids["N"]],
                       "ref_walk_spent": spent}, {"holding": holding, "unsure": unsure})


if __name__ == "__main__":
    unittest.main()
