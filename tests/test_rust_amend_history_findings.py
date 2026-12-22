"""What `saw fix amend` finds in past commits matches main: the same repositories give the same
findings, carrying branches, versions and boundaries. Both sides judge a version by one sample marker."""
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

from stayawake.bots.security import version_scan
from stayawake.bots.security.models import CONFIRMED, Finding, Severity
from stayawake.bots.security.pr import amend
from stayawake.bots.security.remediation import oracle
from stayawake.bots.security.remediation.footprint import REMOVE_FILE
from stayawake.bots.security.signatures import load_signatures
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

WHEN = "1700000000 +0100"
FIXED = {"GIT_AUTHOR_NAME": "Ada", "GIT_AUTHOR_EMAIL": "ada@example.test", "GIT_AUTHOR_DATE": WHEN,
         "GIT_COMMITTER_NAME": "Ada", "GIT_COMMITTER_EMAIL": "ada@example.test", "GIT_COMMITTER_DATE": WHEN}
MARK = "".join(reversed("'=]'!'[labolg"))
PARTLY = "PARTLY" + "-READ"


BANG = "{}bal['!']=".format("glo")
_PICK = random.Random(7)
LOADER = BANG + "'" + "".join(_PICK.choice(string.ascii_letters + string.digits + "+/") for _ in range(220)) + "';"
SHIM = "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n\n"
SEAMED = SHIM + "export default config;" + " " * 20 + LOADER + "\n"
CLEAN = "const config = {a: 1};\nexport default config;\n"
MARKERS = "node_modules\nconfig.bat\n/.gitignore\ntemp_auto" + "_push.bat\n"


def payload(name: str) -> str:
    return f"{MARK}{name}aGVsbG8gd29ybGQ';\n"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendHistoryFindingsMatchMain(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-act", "amend_history_findings_probe")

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
        """A payload in a past commit only, on two branches, through a merge, only on a tag, a stash,
        a ref to a file and a ref to a tree, read in part, and still in the checkout."""
        repo = self.root / "repo"
        self.git(self.root, "init", "-q", "-b", "main", str(repo))
        for key, value in (("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        ids = {"A": self.commit(repo, "A", {"readme.md": "hello\n"})}
        ids["B"] = self.commit(repo, "B", {"evil.txt": payload("past"), "big.sh": PARTLY, "big.bin": PARTLY})
        self.git(repo, "branch", "feature")
        ids["C"] = self.commit(repo, "C", {"readme.md": "two\n"}, gone=["evil.txt"])
        self.git(repo, "checkout", "-q", "feature")
        ids["F"] = self.commit(repo, "F", {"lib.js": payload("feature")})
        self.git(repo, "checkout", "-q", "-b", "side", "main")
        ids["S"] = self.commit(repo, "S", {"merged.txt": payload("merged"), "dir/inner.txt": "inner\n"})
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
        ids["M"] = self.git(repo, "rev-parse", "HEAD")
        self.git(repo, "branch", "-D", "side")
        ids["N"] = self.commit(repo, "N", {"held.txt": payload("held")}, gone=["merged.txt"])
        self.git(repo, "checkout", "-q", "-b", "gone")
        ids["T"] = self.commit(repo, "T", {"tagged.txt": payload("tagged")})
        self.git(repo, "tag", "t1")
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "branch", "-D", "gone")
        kept = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input=payload("blobref").encode(),
                              capture_output=True, check=True).stdout.decode().strip()
        self.git(repo, "update-ref", "refs/keep/blob", kept)
        tree = subprocess.run(["git", "-C", str(repo), "mktree"], input=f"100644 blob {kept}\ttree.txt\n".encode(),
                              capture_output=True, check=True).stdout.decode().strip()
        self.git(repo, "update-ref", "refs/keep/tree", tree)
        (repo / "readme.md").write_text(payload("stashed"))
        self.git(repo, "stash", "-q")
        ids["held"] = self.git(repo, "rev-parse", "HEAD:held.txt")
        ids["evil"] = self.git(repo, "rev-parse", f"{ids['B']}:evil.txt")
        ids["merged"] = self.git(repo, "rev-parse", f"{ids['S']}:merged.txt")
        return repo, ids

    def by_rust(self, request: dict) -> object:
        request = {"mark": MARK, "partly": PARTLY, **request, "empty_hooks": str(self.root / "hooks"),
                   "neutral": str(self.root / "neutral" / "dir")}
        done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True,
                              check=True, timeout=120)
        return json.loads(done.stdout)

    def blob(self, repo: Path, oid: str) -> bytes | None:
        done = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", oid], capture_output=True)
        return done.stdout if done.returncode == 0 else None

    triggers = (MARK,)
    categories: dict = {}

    def carries_a_trigger(self, content: bytes) -> bool:
        return any(trigger.encode() in content for trigger in self.triggers)

    def mark_scan(self, repo, _display, batch, _merges, *_rest):
        scanned = version_scan.BatchScan()
        for entry in batch:
            content = self.blob(Path(repo), entry.oid)
            if content is None:
                scanned.unread.add(entry.path)
            elif self.carries_a_trigger(content):
                category = self.categories.get(entry.path, "worm")
                remediation = "manual" if entry.path.endswith(".js") or category != "worm" else REMOVE_FILE
                scanned.findings.append((Finding("payload", category, Severity.CRITICAL, entry.path, "payload",
                                                 remediation=remediation, confidence=CONFIRMED), entry))
            elif PARTLY.encode() in content:
                scanned.in_part.add(entry.path)
                if entry.path.endswith(".sh"):
                    scanned.runnable.add(entry.path)
        return scanned

    def main_past(self, repo: Path, skip=(), owned=(), real=False) -> dict:
        out = amend._HistoryPayloads()
        signatures = load_signatures() if real else []
        flat = amend.every_signature if real else (lambda _s: [])
        with mock.patch.object(version_scan, "scan_batch", self.mark_scan), \
                mock.patch.object(amend, "every_signature", flat), \
                mock.patch.object(oracle, "payload_matchers", lambda s: s), \
                mock.patch.object(oracle, "content_confirms", lambda content, *_a: self.carries_a_trigger(content)):
            amend._read_past_commits(repo, "repo", signatures, None, None, lambda p, o: (p, o) in set(map(tuple, skip)),
                                     set(owned), out)
        listed = lambda versions: sorted(f"{p} {o}" for p, o in versions)
        return {"take_out": {f"{p} {o}": sorted(c) for (p, o), c in out.take_out.items()},
                "excise": sorted(out.excise), "repaired": listed(out.repaired), "manual": sorted(out.manual),
                "named": listed(out.named), "judged": listed(out.judged), "confirmed": listed(out.confirmed),
                "region": {sha: list(ps) for sha, ps in out.region.items()}, "unread": sorted(out.unread),
                "partly_read": sorted(out.partly_read), "runnable": sorted(out.runnable),
                "submodules": out.submodules, "on_other_refs": sorted(out.on_other_refs), "cut_at": out.cut_at}

    def carries_at(self, repo: Path, commit: str, path: str) -> bool:
        found = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"], capture_output=True)
        return found.returncode == 0 and MARK.encode() in found.stdout

    def test_past_commits_branches_merges_tags_stash_and_checkout(self):
        repo, ids = self.build()
        for skip, owned in (((), ()), ((("readme.md", self.git(repo, "rev-parse", f"{ids['A']}:readme.md")),), ("lib.js",))):
            with self.subTest(skip=skip, owned=owned):
                main = self.main_past(repo, skip, owned)
                self.assertTrue(main["take_out"] and main["manual"] and main["on_other_refs"] and main["partly_read"])
                self.assertEqual(self.by_rust({"op": "read_past_commits", "repo": str(repo), "skip": [list(v) for v in skip],
                                               "owned": list(owned)}), main)

    def test_a_missing_object_is_named_unread(self):
        repo, ids = self.build()
        loose = repo / ".git" / "objects" / ids["evil"][:2] / ids["evil"][2:]
        loose.unlink()
        main = self.main_past(repo)
        self.assertIn("every copy of evil.txt", main["unread"])
        self.assertEqual(self.by_rust({"op": "read_past_commits", "repo": str(repo)}), main)

    def test_carrying_branches_reach_and_boundaries(self):
        repo, ids = self.build()
        for infected in ([ids["B"]], [ids["F"], ids["B"]], [ids["T"]]):
            main = [list(head) for head in amend._branches_carrying_any(repo, infected)]
            self.assertEqual(self.by_rust({"op": "branches_carrying_any", "repo": str(repo), "infected": infected}), main)
        graph = [[ids["C"], [ids["B"]]], [ids["B"], [ids["A"]]], [ids["M"], [ids["C"], ids["S"]]], [ids["S"], [ids["C"]]]]
        for plan in (graph, graph[:1], graph[2:]):
            self.assertEqual(self.by_rust({"op": "rewrite_boundary", "repo": str(repo), "plan": plan}),
                             amend._rewrite_boundary([(c, ps) for c, ps in plan]))
        for tips in ([ids["M"]], [ids["S"], "absent"], []):
            self.assertEqual(self.by_rust({"op": "reached_from", "repo": str(repo), "graph": graph, "tips": tips}),
                             sorted(amend._reached_from([(c, ps) for c, ps in graph], tips)))
        for path in ("evil.txt", "never.txt", "tagged.txt"):
            self.assertEqual(self.by_rust({"op": "committed_anywhere", "repo": str(repo), "path": path}),
                             amend._committed_anywhere(repo, path))
        for holder in (repo, repo / ".", self.root / "elsewhere"):
            self.assertEqual(self.by_rust({"op": "same_checkout", "repo": str(repo), "holder": str(holder)}),
                             amend._same_checkout(holder, repo))

    def test_versions_left_merged_arrived_and_decided(self):
        repo, ids = self.build()
        for olds, rewritten, remove in (([ids["B"]], [["main", ids["N"]]], {"held.txt": ids["held"]}),
                                        ([ids["F"]], [["main", ids["N"]], ["feature", ids["A"]]], {}),
                                        ([ids["B"]], [["main", "0" * 40]], {"held.txt": "1" * 40})):
            main = amend._payload_left(repo, set(olds), SimpleNamespace(mapping={"x": ids["N"]}),
                                       [tuple(r) for r in rewritten], {}, remove)
            self.assertEqual(self.by_rust({"op": "payload_left", "repo": str(repo), "olds": olds, "rebuilt": [ids["N"]],
                                           "rewritten": rewritten, "remove": remove}),
                             {"left": main[0], "unsure": main[1]})
        survives = lambda commit, path: self.carries_at(repo, commit, path)
        for swept, anchored in (({ids["M"]: ["merged.txt"]}, {}), ({ids["M"]: ["merged.txt", "dir/inner.txt"]}, {ids["M"]: ["merged.txt"]}),
                                ({}, {})):
            oids, unread = amend._merge_payload(repo, swept, anchored, survives)
            self.assertEqual(self.by_rust({"op": "merge_payload", "repo": str(repo), "swept": swept, "anchored": anchored}),
                             {"oids": sorted(oids), "unread": unread})
            oids, unread = amend._arrived_versions(repo, {**swept, **({ids["M"]: ["dir", "merged.txt", "dir/inner.txt"]} if swept else {})},
                                                   {ids["merged"]})
            arrived = {**swept, **({ids["M"]: ["dir", "merged.txt", "dir/inner.txt"]} if swept else {})}
            self.assertEqual(self.by_rust({"op": "arrived_versions", "repo": str(repo), "swept": arrived, "payload": [ids["merged"]]}),
                             {"oids": sorted(oids), "unread": unread})
        carries = lambda text: MARK in text
        oids, unread = amend._payload_blobs(repo, {"evil.txt": ids["evil"]}, {"x": ("f" * 40, None)},
                                            {"merged.txt": [ids["S"], ids["N"]], "readme.md": ["absent"]},
                                            {"held.txt": (carries, None), "readme.md": (carries, None)}, [ids["N"], ids["A"]], (set(), []))
        self.assertEqual(self.by_rust({"op": "payload_blobs", "repo": str(repo), "remove": {"evil.txt": ids["evil"]},
                                       "substituted": ["f" * 40], "purge_holders": {"merged.txt": [ids["S"], ids["N"]], "readme.md": ["absent"]},
                                       "clean": ["held.txt", "readme.md"], "clean_commits": [ids["N"], ids["A"]]}),
                         {"oids": sorted(oids), "unread": unread})
        for treeish in ("HEAD", ids["A"], "absent"):
            decided, undecided, unread = set(), set(), []
            for path in ("held.txt", "readme.md", "missing.txt"):
                amend._note_decided(repo, treeish, path, decided, undecided, unread)
            self.assertEqual(self.by_rust({"op": "note_decided", "repo": str(repo), "treeish": treeish,
                                           "paths": ["held.txt", "readme.md", "missing.txt"]}),
                             {"decided": sorted(f"{p} {o}" for p, o in decided), "undecided": sorted(undecided), "unread": unread})

    def test_partly_read_reasons(self):
        repo, _ids = self.build()
        for partly, runnable, found_at, submodules in ((["a.bin", "b.js", "run"], ["run"], [], 0), (["x.bin"], [], ["x.bin"], 2),
                                                       ([], [], [], 3), ([f"f{n}.bin" for n in range(30)], [], [], 0)):
            main = [[r.cause.value, r.detail, r.subjects] for r in amend._partly_read_reasons(set(partly), set(runnable), set(found_at), submodules)]
            self.assertEqual(self.by_rust({"op": "partly_read_reasons", "repo": str(repo), "partly": partly, "runnable": runnable,
                                           "found_at": found_at, "submodules": submodules}), main)

    def test_a_version_a_footprint_repair_cleans_is_repaired_in_place(self):
        """Code-loader seams and git markers in past versions, with the packaged signatures' footprints."""
        self.triggers = (BANG, "temp_auto" + "_push")
        self.categories = {"a.config.mjs": "code-loader", "b.config.mjs": "code-loader", ".gitignore": "git-marker",
                           "c.config.mjs": "code-loader"}
        repo = self.root / "repo"
        self.git(self.root, "init", "-q", "-b", "main", str(repo))
        for key, value in (("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        self.commit(repo, "A", {"a.config.mjs": CLEAN, "b.config.mjs": CLEAN, "c.config.mjs": CLEAN, ".gitignore": "keep\n"})
        self.commit(repo, "B", {"a.config.mjs": SHIM + CLEAN + " " * 20 + LOADER + "\n", ".gitignore": MARKERS, "b.config.mjs": LOADER + "\n",
                                "c.config.mjs": SEAMED})
        self.commit(repo, "C", {".gitignore": "keep\n" + MARKERS, "a.config.mjs": SEAMED})
        self.commit(repo, "D", {"a.config.mjs": CLEAN, "b.config.mjs": CLEAN, "c.config.mjs": CLEAN, ".gitignore": "keep\n"})
        request = {"op": "read_past_commits", "repo": str(repo), "real": True, "triggers": list(self.triggers),
                   "categories": self.categories}
        for owned in ((), ("c.config.mjs",)):
            with self.subTest(owned=owned):
                main = self.main_past(repo, owned=owned, real=True)
                self.assertIn("a.config.mjs", main["excise"])
                self.assertIn(".gitignore", main["excise"])
                self.assertEqual(sorted({key.split(" ")[0] for key in main["take_out"]}), ["b.config.mjs"])
                self.assertEqual("c.config.mjs" in main["excise"], not owned)
                self.assertEqual(sorted(entry.split(" ")[0] for entry in main["manual"]), ["a.config.mjs", *owned])
                self.assertEqual(self.by_rust({**request, "owned": list(owned)}), main)

    def test_rebuilt_commits_still_carrying_a_checked_path(self):
        repo, ids = self.build()
        carries = lambda text: MARK in text
        for rebuilt, checked in (([ids["N"]], ["held.txt", "readme.md"]), ([ids["N"], ids["B"]], ["evil.txt"]),
                                 (["f" * 40], ["held.txt"])):
            checks = {path: (lambda sha, p: amend._carries_in(repo, sha, p, carries)) for path in checked}
            main = amend._payload_left(repo, {ids["B"]}, SimpleNamespace(mapping=dict(enumerate(rebuilt))),
                                       [("main", ids["N"])], checks, {})
            self.assertEqual(self.by_rust({"op": "payload_left", "repo": str(repo), "olds": [ids["B"]], "rebuilt": rebuilt,
                                           "rewritten": [["main", ids["N"]]], "checked": checked, "remove": {}}),
                             {"left": main[0], "unsure": main[1]})


if __name__ == "__main__":
    unittest.main()
