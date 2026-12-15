"""saw-git lists what a repository's history stores as main does: the refs, stash entries and checkouts that
keep it reachable, every version stored at every path, its symlink targets and its Git LFS pointers and objects, in
the same order, on the shapes main's history tests build. Two differences are the rebuild's (see
`TheRebuildReadsWhatMainCannot`)."""
import hashlib
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from stayawake.bots.security.targets.history import versions_by_path
from stayawake.lib.git import history_tips as tipsmod
from stayawake.lib.git import lfs, objects, query
from tests.support import history_store_repos as repos
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import ProbeCase

WALKS = ("stored_entries", "stored_as_links", "stored_link_targets", "reachable_blobs", "versions_by_path")
LARGEST_SIZE = 2 ** 64 - 1


def _walked(op: str, repo: str, limit: int, offline: bool):
    """Ask main one walk of a history. Takes the op, the repo, the bound and whether to stay local. Returns the
    answer in the probe's form."""
    if op == "versions_by_path":
        grouped, complete = versions_by_path(repo, limit=limit, offline=offline)
        return [list(grouped.items()), complete]
    found, complete = getattr(query, op)(repo, limit=limit, offline=offline)
    if op == "stored_entries":
        return [[[path, [list(entry) for entry in entries]] for path, entries in found.items()], complete]
    if op == "stored_as_links":
        return [[[path, sorted(shas)] for path, shas in found.items()], complete]
    return [list(found.items()) if isinstance(found, dict) else found, complete]


def mains_answer(request: dict):
    """Ask main's own code the question a probe request asks. Takes the request. Returns main's answer in the
    probe's form."""
    op, repo = request["op"], request.get("repo")
    data = bytes.fromhex(request.get("data", ""))
    if op in WALKS:
        answer = _walked(op, repo, request.get("limit", 200_000), request.get("offline", True))
    elif op == "history_tips":
        answer = tipsmod.history_tips(Path(repo))
    elif op == "refs_containing":
        answer = tipsmod.refs_containing(Path(repo), request["commit"])
    elif op == "holds_its_objects":
        answer = query.holds_its_objects(repo)
    elif op == "link_targets":
        text_of, complete = objects.link_targets(repo, request["oids"])
        answer = [sorted(text_of.items()), complete]
    elif op == "store_of":
        answer = lfs.store_of(repo)
    elif op == "local_object":
        answer = lfs.local_object(Path(request["store"]), data)
    elif op == "pointer":
        answer = [lfs.only_a_pointer(data), lfs.checked_out_object(data), lfs.named_object(data)]
    else:
        answer = [[oid, kind, body.hex(), whole] for oid, kind, body, whole in objects.batch_objects(data)]
    return json.loads(json.dumps(answer, default=str))


def held_as_the_largest(answer):
    """Write a pointer answer with each size past the largest the rebuild holds written as that largest. Takes the
    answer. Returns it."""
    return [[part[0], min(part[1], LARGEST_SIZE)] if isinstance(part, list) else part for part in answer]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class HistoryStoreMatchesMain(GitSandbox, ProbeCase):
    package = "saw-git"
    example = "history_store_probe"
    maxDiff = None

    def setUp(self):
        super().setUp()
        self.folders = {"hooks": str(self.root / "hooks"), "neutral": str(self.root / "neutral" / "dir")}
        for folder in self.folders.values():
            Path(folder).mkdir(parents=True)

    def compare(self, requests: list[dict], adjust=lambda request, answer: answer) -> list:
        """Ask main and the probe the same questions and compare the answers. Takes the requests and how to write
        main's answer for a request. Returns main's answers."""
        requests = [{**self.folders, **request} for request in requests]
        expected = [adjust(request, mains_answer(request)) for request in requests]
        for request, answer, main in zip(requests, self.probe(requests), expected):
            with self.subTest(**{key: value for key, value in request.items() if key not in self.folders}):
                self.assertEqual(answer, main)
        return expected

    def test_each_history_is_listed_and_walked_as_main_does(self):
        history = repos.history_repo(self)
        partial = repos.deep_repo(self, "partial")
        self.git(partial, "config", "remote.origin.promisor", "true")
        shapes = [history, self.root / "history-other", repos.gitlink_repo(self, "gitlink-held", True),
                  repos.gitlink_repo(self, "gitlink-absent", False), repos.missing_object_repo(self, "missing-blob", "a.txt"),
                  repos.missing_object_repo(self, "missing-tree", "dir"), repos.odd_tree_repo(self), partial,
                  self.new_repo("empty")]
        ops = ("history_tips", "holds_its_objects", "store_of", *WALKS)
        requests = [{"op": op, "repo": str(repo)} for repo in shapes for op in ops]
        requests += [{"op": op, "repo": str(partial), "offline": False} for op in WALKS]
        requests += [{"op": op, "repo": str(history), "pass": True} for op in ("history_tips", "stored_entries")]
        first = self.rev(history, "main~1")
        requests += [{"op": "refs_containing", "repo": str(history), "commit": commit} for commit in (first, "wt", "f" * 40)]
        links = [self.rev(history, f"{ref}:link") for ref in ("main", "main~1", "side")]
        oids = [*links, self.rev(history, "main:README.md"), self.rev(history, "main"), "f" * 40]
        requests.append({"op": "link_targets", "repo": str(history), "oids": oids})
        main = dict(zip(((r["op"], r["repo"], r.get("offline", True)) for r in requests), self.compare(requests)))
        tips = [name for name, _tip in main["history_tips", str(history), True][0]]
        self.assertTrue({"stash@{1}", "worktrees/history-other/refs/bisect/bad", "worktrees/history-other/ORIG_HEAD",
                         "worktrees/history-other/refs/worktree/kept"} <= set(tips), tips)
        targets = dict(main["stored_link_targets", str(history), True][0])
        self.assertEqual(sorted(targets["link"]), ["README.md", "only-on-side.js", "src/app/core/a.js"])
        complete = {name: main["stored_entries", str(self.root / name), True][1]
                    for name in ("history", "gitlink-held", "gitlink-absent", "missing-blob", "missing-tree", "odd-trees")}
        self.assertEqual(complete, {"history": True, "gitlink-held": True, "gitlink-absent": False, "missing-blob": False,
                                    "missing-tree": False, "odd-trees": False})
        self.assertEqual(main["stored_entries", str(partial), True], [[], False])
        self.assertTrue(main["stored_entries", str(partial), False][1])

    def test_a_checkout_whose_git_folder_name_is_not_utf8_is_listed_as_main_does(self):
        repo = self.new_repo("bytes")
        self.write(repo, "a.txt", "a\n")
        self.commit(repo, "a")
        other = self.root / os.fsdecode(b"w\xff")
        self.git(repo, "worktree", "add", "-q", str(other), "-b", "wt")
        self.git(other, "update-ref", "refs/bisect/bad", "HEAD")
        self.git(other, "update-ref", "refs/worktree/kept", "HEAD")
        self.git(other, "update-ref", "ORIG_HEAD", "HEAD")
        named_as_text = lambda _request, answer: json.loads(json.dumps(answer).replace("\\udcff", "\\ufffd"))
        main = self.compare([{"op": "history_tips", "repo": str(repo)}], named_as_text)[0]
        self.assertTrue({"worktrees/w\ufffd/refs/bisect/bad", "worktrees/w\ufffd/refs/worktree/kept",
                         "worktrees/w\ufffd/ORIG_HEAD"} <= {name for name, _tip in main[0]}, main)
        self.assertEqual(main[1], [])

    def test_a_bound_cuts_the_walk_where_main_cuts_it(self):
        deep, history = repos.deep_repo(self), repos.history_repo(self)
        requests = [{"op": op, "repo": str(repo), "limit": limit} for repo in (deep, history)
                    for limit in (1, 2, 3, 4, 5, 8, 13, 21) for op in ("stored_entries", "reachable_blobs", "versions_by_path")]
        answers = self.compare(requests)
        completes = {answer[1] for answer in answers}
        self.assertEqual(completes, {True, False})
        self.assertTrue(any(answer[0] and not answer[1] for answer in answers), "no bound cut a walk part way")

    def test_git_lfs_pointers_and_objects_are_read_as_main_reads_them(self):
        repo = self.new_repo("lfs")
        good, _ = repos.lfs_object(self, repo, b"the object\n")
        wrong_size, _ = repos.lfs_object(self, repo, b"grown later\n")
        wrong_size = wrong_size.replace(b"size 12", b"size 11")
        changed, changed_path = repos.lfs_object(self, repo, b"changed object\n")
        changed_path.write_bytes(b"CHANGED OBJECT\n")
        linked, linked_path = repos.lfs_object(self, repo, b"reached through a link\n")
        linked_path.rename(linked_path.with_name("elsewhere"))
        os.symlink("elsewhere", linked_path)
        missing = repos.pointer_bytes(hashlib.sha256(b"never stored").hexdigest(), 12)
        self.write(repo, "big.bin", good.decode())
        self.commit(repo, "a pointer")
        from_history = self.git(repo, "cat-file", "blob", "HEAD:big.bin").encode()
        store = str(self.root / "lfs" / ".git" / "lfs" / "objects")
        requests = [{"op": "store_of", "repo": str(repo)}]
        requests += [{"op": "local_object", "store": store, "data": data.hex()}
                     for data in (from_history, wrong_size, changed, linked, missing, b"", b"not a pointer")]
        requests += [{"op": "pointer", "data": data.hex()} for data in pointer_variants()]
        answers = self.compare(requests, lambda request, answer: held_as_the_largest(answer) if request["op"] == "pointer" else answer)
        self.assertEqual(answers[0], store)
        self.assertEqual([answer is not None for answer in answers[1:8]], [True, False, False, False, False, False, False])
        self.assertTrue(any(answer[0] for answer in answers[8:]) and any(answer[1] for answer in answers[8:]))

    def test_a_batch_stream_is_framed_as_main_frames_it(self):
        streams = [b"", b"a blob 3\nabc\n", b"a blob 3\nabc\nb missing\nc tree 0\n\n", b"a blob 9\nshort", b"a blob x\nabc\n",
                   b"a blob\n", b"a blob 3", b" a\x0bblob\x0c3 \nabc\n", b"a blob 0\n\nb blob 1\nz\n"]
        self.compare([{"op": "batch_objects", "data": stream.hex()} for stream in streams])


def pointer_variants() -> list[bytes]:
    """Write the pointer shapes main reads: canonical, the other spec names, extensions, line endings, white space,
    signed and oversized sizes, keys out of order or repeated, and pointers past a pointer's length."""
    oid = "0123456789abcdef" * 4
    version = b"version https://git-lfs.github.com/spec/v1\n"
    body = f"oid sha256:{oid}\nsize 12\n".encode()
    ext = f"ext-0-foo sha256:{oid}\n".encode()
    sizes = [b"+12", b"-0", b"-5", b"012", b"9223372036854775807", b"9223372036854775808", b"18446744073709551616",
             b"99999999999999999999999", b""]
    variants = [version + body, version + ext + body, version + ext + ext + body, version + ext + ext.replace(b"foo", b"bar") + body,
                version + ext.replace(b"ext-0-foo", b"ext-1-_") + body, version + ext.replace(b"foo", b"!") + body,
                version + ext.replace(b"ext-0", b"ext-x") + body, b"version https://hawser.github.com/spec/v1\n" + body,
                b"version http://git-media.io/v/2\n" + body, (version + body).replace(b"\n", b"\r\n"),
                b"\xc2\xa0\xe2\x80\xa8" + version + body + b"\xe3\x80\x80", b"\xa0" + version + body + b"\xa0", b"\x1c" + version + body,
                version + f"size 12\noid sha256:{oid}\n".encode(), version + body + body, version + body.upper(),
                version + body + b"foo bar\n", b"foo bar\n" + version + body, b"", b"git-lfs", b"\xff\xfe git-lfs \x80",
                version + body + b"x" * 2000, b"x" * 2000 + version + body, version + b"\xff" + body]
    variants += [version + f"oid sha256:{oid}\nsize ".encode() + size + b"\n" for size in sizes]
    return variants


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheRebuildReadsWhatMainCannot(GitSandbox, ProbeCase):
    """Where the rebuild answers better than main: a SHA-256 repository's trees, and a pointer size past the largest
    a file can have."""

    package = "saw-git"
    example = "history_store_probe"
    maxDiff = None

    def test_a_sha256_repository_is_walked_whole_where_main_misreads_its_trees(self):
        repo = self.owned(self.root / "sha256")
        repo.mkdir()
        made = self.git_may_fail(repo, "init", "-q", "-b", "main", "--object-format=sha256")
        if made.returncode != 0:
            self.skipTest("this git makes no SHA-256 repository")
        for key, value in (("user.email", "t@t.test"), ("user.name", "T"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        self.write(repo, "src/a.js", "one\n")
        self.write(repo, "README.md", "readme\n")
        self.commit(repo, "one")
        self.write(repo, "src/a.js", "two\n")
        self.commit(repo, "two")
        listed = self.git(repo, "log", "--format=%H").split()
        truth = sorted({(line.split()[2], line.split("\t", 1)[1]) for commit in listed
                        for line in self.git(repo, "ls-tree", "-r", commit).splitlines()}, key=lambda pair: (pair[1], pair[0]))
        request = {"op": "reachable_blobs", "repo": str(repo), "hooks": str(self.root), "neutral": str(self.root)}
        rebuild = self.probe([request])[0]
        main = mains_answer(request)
        self.assertEqual((sorted(map(tuple, rebuild[0]), key=lambda pair: (pair[1], pair[0])), rebuild[1]), (truth, True))
        self.assertNotEqual(sorted(map(tuple, main[0])), sorted(truth))
        self.assertFalse(main[1])

    def test_a_pointer_size_past_the_largest_is_held_as_the_largest(self):
        oid = "0123456789abcdef" * 4
        data = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 99999999999999999999999\n".encode()
        request = {"op": "pointer", "data": data.hex(), "hooks": str(self.root), "neutral": str(self.root)}
        self.assertEqual(mains_answer(request), [False, None, [oid, 99999999999999999999999]])
        self.assertEqual(self.probe([request])[0], [False, None, [oid, LARGEST_SIZE]])


if __name__ == "__main__":
    unittest.main()
