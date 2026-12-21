"""Runs main's delivery and preserve and the Rust probe on the same repository, and reads what each left."""
import json
import os
import subprocess
import types
from unittest import mock

from stayawake.bots.security.remediation import delivery, preserve
from stayawake.lib import git as gitutil
from stayawake.lib.git.merge import detect as mergedetect
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

STAMP = "2026-01-02-030405"


def _listed(found) -> list:
    return sorted(found)


def _ordered(found: dict) -> list:
    return [[key, list(values)] for key, values in found.items()]


def _brought(found) -> dict:
    return {"commit": found.commit, "added": [list(pair) for pair in found.added], "changed": list(found.changed),
            "parentless": found.parentless}


def _finding(spec: dict) -> types.SimpleNamespace:
    fields = {"path": "", "confidence": "confirmed", "remediation": "manual", "advisory_only": False, "commit_sha": None,
              "related_paths": [], "payload_paths": []}
    return types.SimpleNamespace(**{**fields, **spec})


def _walk(walk: str) -> dict:
    return {} if not walk else {"all_branches": True} if walk == "every" else {"start": walk}


def main_delivery(repo, case: dict):
    """Answer one request with main's delivery, in the form the probe writes."""
    op, path = case["op"], case.get("path", "")
    try:
        if op == "history_of":
            return delivery.history_of(repo, path, **_walk(case["walk"]))
        if op == "came_after":
            return delivery.came_after(repo, path, case["forms"], case["start"])
        if op == "files_naming":
            found = delivery.files_naming(repo, case["paths"])
            return None if found is None else {key: _listed(value) for key, value in found.items()}
        if op == "commits_carrying":
            return delivery.commits_carrying(repo, path, lambda sha, _path: sha in case["carrying"])
        if op == "first_carriers":
            return _ordered(delivery.first_carriers(repo, case["carriers"]))
        if op == "add_first_carriers":
            deliveries, unread = {sha: tuple(paths) for sha, paths in case["deliveries"]}, []
            delivery.add_first_carriers(repo, case["carriers"], deliveries, unread)
            return {"deliveries": _ordered(deliveries), "unread": unread}
        if op == "brought_by":
            return _brought(delivery.brought_by(repo, case["commit"]))
        if op == "origin_of":
            deliveries = {sha: tuple(paths) for sha, paths in case["deliveries"]}
            known = delivery.brought_by_each(repo, list(deliveries))
            found = delivery.origin_of(path, deliveries, known)
            return {"commit": found.commit, "payloads": list(found.payloads), "unread": found.unread,
                    "brought": {sha: None if each is None else _brought(each) for sha, each in known.items()}}
        if op == "born_at_merge":
            return _listed(mergedetect.born_at_merge(repo, case["commit"], case["paths"]))
        if op == "delivery_subtree":
            return mergedetect.delivery_subtree(repo, case["commit"], path)
        if op == "swept_by":
            return delivery.swept_by(repo, case["commit"], case["related"], case["anchors"])
        findings = [_finding(spec) for spec in case["findings"]]
        if op == "confirmed_commits":
            return [[f.commit_sha, list(anchors)] for f, anchors in delivery.confirmed_commits(findings)]
        out = delivery.sweep_merges(repo, findings)
        return {"swept": _ordered(out.swept), "payload": _ordered(out.payload), "left_to_ask": _ordered(out.left_to_ask),
                "failed": [list(pair) for pair in out.failed]}
    except gitutil.Unread as missed:
        return {"unread": missed.subject}


def main_preserve(repo, case: dict):
    """Answer one request with main's preserve, in the form the probe writes."""
    if case["op"] == "can_hold":
        return preserve.can_hold(repo)
    marker = case.get("confirms", "").encode()
    with mock.patch.object(preserve.time, "strftime", return_value=STAMP):
        try:
            done = preserve.preserve(repo, case.get("remembered"), condemned=case.get("condemned", []),
                                     removed=case.get("removed", []), cleaned=case.get("cleaned", []),
                                     unread=case.get("unread", []), limit=case.get("limit", preserve.MAX_SAVED_BYTES),
                                     confirms=lambda data, _path, _link: bool(marker) and marker in data)
        except OSError as error:
            return {"raised": str(error)}
    return {"branch": done.branch, "files": done.files, "reason": done.reason, "blocked": done.blocked,
            "withheld": done.withheld, "unsaved": done.unsaved, "unread": done.unread, "note": done.note()}


class DeliverySides(GitSandbox):
    """Each test builds its repositories in a sandbox of its own and asks both sides about them."""

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-act", "remediation_delivery_probe")

    def rust(self, repo, case: dict):
        folders = {name: str(self.owned(self.root / name)) for name in ("hooks", "neutral", "scratch")}
        for folder in folders.values():
            os.makedirs(folder, exist_ok=True)
        request = {**case, **folders, "repo": str(repo), "env": dict(os.environ), "stamp": STAMP}
        printed = subprocess.run([str(self.probe)], input=json.dumps(request), capture_output=True, text=True,
                                 check=True).stdout
        answer = json.loads(printed)
        if case["op"] == "files_naming" and answer:
            answer = {key: _listed(value) for key, value in answer.items()}
        if case["op"] == "born_at_merge" and isinstance(answer, list):
            answer = _listed(answer)
        return answer

    def left(self, repo) -> dict:
        """Read what a run left: every ref, each branch's files, the index and the working tree's state."""
        refs = self.git(repo, "for-each-ref", "--format=%(refname)").split()
        saved = {ref: self.git(repo, "ls-tree", "-r", ref) for ref in refs if "uncommitted" in ref}
        return {"refs": refs, "saved": saved, "index": self.git(repo, "ls-files", "-s"),
                "status": self.git(repo, "status", "--porcelain", "--untracked-files=all")}
