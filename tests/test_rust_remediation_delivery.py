"""saw-act reads what a delivery brought, sweeps an evil merge and saves the uncommitted work as main's
remediation does: the same answers, and the same branch, index and working tree left behind."""
import os
import shutil
import unittest

from tests.support.remediation_delivery_sides import DeliverySides, main_delivery, main_preserve

MISSING = "f" * 40


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class DeliveryMatchesMain(DeliverySides):

    def history(self):
        repo = self.new_repo()
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "lib/util.js", "util\n")
        first = self.commit(repo, "init")
        self.write(repo, "kit/payload.js", "PAYLOAD\n")
        self.write(repo, "kit/loader.js", "load\n")
        self.write(repo, "index.js", "require('./kit/payload.js')\n")
        (repo / "blob.bin").write_bytes(b"\0payload.js")
        delivered = self.commit(repo, "deliver")
        self.write(repo, "kit/payload.js", "PAYLOAD2\n")
        later = self.commit(repo, "change")
        self.git(repo, "checkout", "-q", "-b", "side", first)
        self.write(repo, "side.js", "side\n")
        self.write(repo, "kit/payload.js", "elsewhere\n")
        side = self.commit(repo, "side")
        self.git(repo, "update-ref", "refs/remotes/origin/side", side)
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "branch", "-D", "side")
        self.git(repo, "checkout", "-q", "-b", "other", later)
        self.write(repo, "other.js", "other\n")
        self.commit(repo, "other")
        self.git(repo, "checkout", "-q", "main")
        self.git(repo, "merge", "--no-ff", "--no-commit", "-q", "other")
        self.write(repo, "drop/x/payload.js", "PAYLOAD\n")
        self.write(repo, "drop/x/y.js", "y\n")
        self.write(repo, "drop/z.js", "z\n")
        self.write(repo, "README.md", "readme\nedited while merging\n")
        merge = self.commit(repo, "Merge branch 'other'")
        return repo, {"first": first, "delivered": delivered, "later": later, "side": side, "merge": merge}

    def cases(self, ids):
        first, delivered, later, side, merge = (ids[name] for name in ("first", "delivered", "later", "side", "merge"))
        payload = "kit/payload.js"
        findings = [
            {"commit_sha": merge, "related_paths": ["drop/x/payload.js", "drop/x/y.js", "drop/z.js", "README.md"],
             "payload_paths": ["drop/x/payload.js"]},
            {"commit_sha": merge[:12], "related_paths": ["README.md"]},
            {"commit_sha": "deadbeef", "related_paths": ["a.js", "b.js"]},
            {"commit_sha": delivered, "related_paths": ["kit/loader.js", payload], "confidence": "heuristic"},
            {"path": payload, "commit_sha": None},
            {"commit_sha": later, "related_paths": [payload], "remediation": "report"},
            {"commit_sha": first, "related_paths": ["README.md", "x.js"], "confidence": "heuristic"},
            {"path": "x.js", "advisory_only": True},
            {"commit_sha": "", "related_paths": ["y.js"]},
        ]
        yield from ({"op": "history_of", "path": path, "walk": walk} for path in (payload, "absent.js")
                    for walk in ("", "every", delivered, "not-an-id"))
        yield from ({"op": "came_after", "path": path, "forms": forms, "start": start}
                    for path in (payload, "absent.js") for forms in ([delivered], [later], [side], ["zz"], [side, "zz"], [])
                    for start in ("", delivered))
        yield {"op": "files_naming", "paths": [payload, payload, "nothing.x", "dir/", "", "./kit/loader.js/."]}
        yield {"op": "files_naming", "paths": [f"p{n}.js" for n in range(70)]}
        yield from ({"op": "commits_carrying", "path": payload, "carrying": carrying} for carrying in ([delivered, side], []))
        carriers = {payload: [delivered, later, side], "kit/loader.js": [delivered]}
        yield {"op": "first_carriers", "carriers": carriers}
        yield {"op": "first_carriers", "carriers": {payload: [MISSING]}}
        yield {"op": "add_first_carriers", "carriers": {**carriers, "gone.js": [MISSING]},
               "deliveries": [[delivered, ["index.js"]], [merge, []]]}
        yield from ({"op": "brought_by", "commit": commit} for commit in (first, delivered, later, merge, MISSING))
        yield from ({"op": "origin_of", "path": path, "deliveries": deliveries}
                    for path in ("kit/loader.js", "drop/z.js", "absent.js")
                    for deliveries in ([[delivered, [payload]], [merge, ["drop/x/payload.js"]]], [[MISSING, []], [merge, []]]))
        yield from ({"op": "born_at_merge", "commit": commit, "paths": ["drop/x/payload.js", "README.md", "other.js", "kit"]}
                    for commit in (merge, delivered, MISSING))
        yield from ({"op": "delivery_subtree", "commit": commit, "path": path} for commit in (merge, delivered, MISSING)
                    for path in ("drop/x/payload.js", payload, "payload.js", "drop//x/y.js"))
        yield from ({"op": "swept_by", "commit": merge, "related": related, "anchors": anchors}
                    for related, anchors in ((findings[0]["related_paths"], ["drop/x/payload.js"]), (["README.md"], []),
                                             (["drop/z.js", "drop/zz.js"], ["drop/z.js"])))
        for chosen in (findings, findings[::-1], findings[2:5]):
            yield {"op": "confirmed_commits", "findings": chosen}
            yield {"op": "sweep_merges", "findings": chosen}

    def test_each_question_about_a_delivery_is_answered_as_main_answers_it(self):
        repo, ids = self.history()
        for case in self.cases(ids):
            with self.subTest(case=case):
                self.assertEqual(self.rust(repo, case), main_delivery(repo, case))


WORK = {"op": "preserve"}
NAMED = {"condemned": ["payload.js", "kit/clean.js", "gone.js"], "cleaned": ["kit/clean.js", "elsewhere.js"]}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class PreservingMatchesMain(DeliverySides):

    def working(self, name, committed=True, identity=True, taken=0):
        repo = self.new_repo(name)
        if committed:
            self.write(repo, "README.md", "readme\n")
            self.write(repo, "kit/clean.js", "was clean\n")
            self.write(repo, "old.js", "old\n")
            self.commit(repo, "init")
            self.write(repo, "README.md", "readme\nedited\n")
            self.write(repo, "kit/clean.js", "cleaned now\n")
            (repo / "old.js").unlink()
            self.git(repo, "add", "old.js")
        self.write(repo, "notes.txt", "mine\n")
        self.write(repo, "payload.js", "PAYLOAD\n")
        self.write(repo, "carries.js", "x MARK y\n")
        self.write(repo, "big.bin", "b" * 300)
        self.write(repo, "deep/unread/file.js", "unread\n")
        (repo / "run.sh").write_text("#!/bin/sh\n")
        (repo / "run.sh").chmod(0o755)
        os.symlink("notes.txt", repo / "link")
        if not identity:
            self.git(repo, "config", "--unset", "user.name")
        for count in range(taken):
            suffix = "" if count == 0 else f"-{count + 1}"
            self.git(repo, "update-ref", f"refs/heads/saw/uncommitted-2026-01-02-030405{suffix}", "HEAD")
        return repo

    def assert_same(self, case, **shape):
        sides = {}
        for side, run in (("main", main_preserve), ("rust", self.rust)):
            repo = self.working(f"{side}-{len(self.seen)}", **shape)
            sides[side] = (run(repo, case), self.left(repo))
        self.seen.append(case)
        self.assertEqual(sides["rust"], sides["main"])
        return sides["main"][0]

    def setUp(self):
        super().setUp()
        self.seen = []

    def test_the_uncommitted_work_is_saved_on_the_branch_main_saves(self):
        cases = [WORK, {**WORK, **NAMED}, {**WORK, "confirms": "MARK"}, {**WORK, "limit": 100},
                 {**WORK, "removed": ["notes.txt"], "unread": ["deep/unread/file.js", "payload.js"], "condemned": ["payload.js"]},
                 {**WORK, "remembered": ["notes.txt", "payload.js", "old.js"]}, {**WORK, "remembered": []},
                 {**WORK, **NAMED, "confirms": "cleaned", "remembered": ["kit/clean.js", "notes.txt"]},
                 {**WORK, "condemned": ["notes.txt", "payload.js", "carries.js", "big.bin", "deep/unread/file.js", "run.sh",
                                        "link", "README.md", "old.js", "kit/clean.js"]}]
        for case in cases:
            with self.subTest(case=case):
                self.assert_same(case)

    def test_what_stops_the_branch_is_named_as_main_names_it(self):
        for case, shape in (({**WORK}, {"identity": False}), ({**WORK}, {"committed": False}), ({**WORK}, {"taken": 1}),
                            ({**WORK}, {"taken": 3}), ({"op": "can_hold"}, {}), ({"op": "can_hold"}, {"committed": False})):
            with self.subTest(case=case, shape=shape):
                self.assert_same(case, **shape)
