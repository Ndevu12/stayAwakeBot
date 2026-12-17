"""saw-detect's git-history matcher reads a repository's history as main's does: the same findings, commits, refs,
notes and read errors, in the same order, on every shape main's evil-merge tests build, except the one difference the
rebuild fixes (see `_fixed_in_rebuild`)."""
import copy
import io
import json
import os
import shutil
import subprocess
import unittest
from contextlib import ExitStack, redirect_stderr
from unittest import mock

from stayawake.bots.security.matchers import content, git_history
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from stayawake.lib.git.merge import corroborate
from stayawake.utils import scratch
from tests.support.git_history_cases import history_cases
from tests.support.git_history_exact_names import EXACT_NAMES
from tests.support.git_history_rebuild_changes import COMMIT_WROTE_PAYLOAD, RESOLUTION_WROTE
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import ProbeCase, built_example

_LIMITS = {
    "most_merges_checked": (git_history, "MOST_MERGES_CHECKED"),
    "largest_blob_bytes": (corroborate, "_EACH_MAX"),
    "merge_bytes": (corroborate, "_MERGE_BYTES_MAX"),
    "scan_bytes": (corroborate, "_SCAN_BYTES_MAX"),
    "scan_files": (corroborate, "_SCAN_FILES_MAX"),
    "parent_files": (corroborate, "_PARENT_FILES_MAX"),
    "parent_searches": (corroborate, "_SEARCHES_MAX"),
}


_REPLAY_WARNING = "saw: the clean merge could not be replayed for "
_SCAN_STOPPED = "the scan stopped"
_NO_SCRATCH = "a folder for a borrowed object store could not be made"


def _blocked_scratch(root) -> object:
    """Make a scratch root where the folder for a borrowed object store cannot be made: a file holds its name.
    Takes the folder to make it in. Returns the root."""
    blocked = root / "blocked-scratch"
    blocked.mkdir(exist_ok=True)
    (blocked / scratch._slug("a borrowed object store")).write_text("")
    return blocked


def _main_run(repo, fields: dict, signatures, exec_sink: bool, sandbox) -> dict:
    """Run main's matcher over a repository. Takes the folder, the request's fields, the signatures, the
    exec-sink answer and the test's folder. Returns what it found and left on the target, and the replay warnings
    it printed, in the probe's form; or that the scan stopped, when main raised out of it."""
    target = LocalRepoTarget(str(repo), "repo", ScanOptions())
    if "merge_scope" in fields:
        target.merge_scope = list(fields["merge_scope"])
    sink = lambda _text: exec_sink  # noqa: E731
    flagged_by_merge = {}
    mains_finding = git_history.GitHistoryMatcher._finding

    def recorded_finding(target, sha, evil, loader_sig, heuristic_sig):
        flagged_by_merge[sha] = dict(evil)
        return mains_finding(target, sha, evil, loader_sig, heuristic_sig)

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(git_history.GitHistoryMatcher, "_finding", staticmethod(recorded_finding)))
        for name, value in fields.get("limits", {}).items():
            module, attribute = _LIMITS[name]
            stack.enter_context(mock.patch.object(module, attribute, value))
        stack.enter_context(mock.patch.object(content, "_has_exec_sink_beyond_decoding", sink))
        stack.enter_context(mock.patch.dict(content.CORROBORATORS, {"exec-sink": sink}))
        if fields.get("scratch_blocked"):
            stack.enter_context(mock.patch.object(scratch, "_root", _blocked_scratch(sandbox)))
        printed = stack.enter_context(redirect_stderr(io.StringIO()))
        try:
            found = git_history.GitHistoryMatcher().scan(target, signatures.get("git-history", []),
                                                         all_signatures=every_signature(signatures))
        except OSError:
            return {"error": _SCAN_STOPPED}
    warnings = [_REPLAY_WARNING + printed_line.removesuffix("\n") for printed_line in printed.getvalue().split(_REPLAY_WARNING)[1:]]
    answer = json.loads(json.dumps({"findings": [f.to_dict() for f in found], "read_errors": target.read_errors,
                                    "notes": target.coverage_notes, "merges_left_unchecked": target.merges_left_unchecked,
                                    "replay_warnings": warnings}))
    return _fixed_in_rebuild(answer, flagged_by_merge)


# Main's reason for a path no parent stores: the merge brought in a whole new file.
_ABSENT_FROM_EVERY_PARENT = "introduced file absent from every parent (review-evading)"


def _what_the_merge_added(reasons: dict) -> str:
    """Say what a merge added that neither side had, as the rebuild words it (#2081). Takes each flagged path's reason
    from main. Returns the clause."""
    total = len(reasons)
    new = sum(1 for reason in reasons.values() if reason == _ABSENT_FROM_EVERY_PARENT)
    if new == total:
        return f"{total} new file(s) this merge added that neither side had"
    lines = f"{total} file(s) where this merge added lines neither side had"
    return f"{lines}, {new} of them new files" if new else lines


def _fixed_in_rebuild(main: dict, flagged_by_merge: dict) -> dict:
    """Write main's answer as the rebuild fixes it: an evil-merge finding's first clause says whether the merge added
    lines to files a side had or new files (#2081), where main says files every time. Nothing else changes. Takes main's
    answer and the paths main flagged, with why, per merge. Returns the answer."""
    for finding in main.get("findings", []):
        reasons = flagged_by_merge.get(finding["commit_sha"])
        if reasons is None:
            continue
        mains_clause = f"{len(reasons)} file(s) this merge added that neither side had; "
        if not finding["evidence"].startswith(mains_clause):
            raise AssertionError(f"main's evil-merge evidence no longer opens as it did: {finding['evidence']!r}")
        finding["evidence"] = f"{_what_the_merge_added(reasons)}; " + finding["evidence"].removeprefix(mains_clause)
    return main


def _commit_payloads_apart(answer: dict) -> tuple[dict, list]:
    """Take the findings and notes of payloads commits wrote out of the rebuild's answer, which main has no rule for.
    Takes the answer. Returns the rest and those findings."""
    rest = copy.deepcopy(answer)
    found = [finding for finding in rest.get("findings", []) if finding.get("vector") == "commit-payload"]
    if "findings" in rest:
        rest["findings"] = [finding for finding in rest["findings"] if finding.get("vector") != "commit-payload"]
    if "notes" in rest:
        rest["notes"] = [note for note in rest["notes"] if "that commits wrote could not be read" not in note]
    return rest, found


def _resolution_wrote_apart(name: str, rebuilt: dict, main: dict) -> tuple[dict, dict]:
    """Leave out of both answers what judging a conflict resolution by the lines it wrote changes, for a case in
    `RESOLUTION_WROTE`, after checking the rebuild names such a line. Takes the case and both answers. Returns them."""
    if name not in RESOLUTION_WROTE:
        return rebuilt, main
    rebuilt, main = copy.deepcopy(rebuilt), copy.deepcopy(main)
    wrote = [finding for finding in rebuilt["findings"] if "conflict resolution wrote" in finding["evidence"]]
    named = [finding for finding in rebuilt["findings"] if finding["vector"] == "evil-merge" and finding["related_paths"]]
    if not (wrote or named):
        raise AssertionError(f"the rebuild no longer judges {name!r} by what its resolution wrote ({RESOLUTION_WROTE[name]})")
    rebuilt["findings"] = [finding for finding in rebuilt["findings"] if finding not in wrote]
    main["findings"] = [finding for finding in main["findings"] if "could not be read in full" not in finding["evidence"]]
    for finding in rebuilt["findings"] + main["findings"]:
        finding["related_paths"] = []
    return rebuilt, main


def _for_merge(value, merge: str):
    """Name a merge in a recorded value. Takes the value and the merge's short id. Returns the value with `{merge}`
    replaced."""
    if isinstance(value, str):
        return value.replace("{merge}", merge)
    if isinstance(value, list):
        return [_for_merge(item, merge) for item in value]
    return value


def _read_exactly(name: str, main: dict) -> dict:
    """Write main's answer into the rebuild's for a case recorded in `EXACT_NAMES`, after checking main still gives its
    own recorded value for each field. Takes the case and main's answer. Returns the rebuild's answer."""
    exact = EXACT_NAMES.get(name)
    if exact is None:
        return main
    merge = main["findings"][0]["commit_sha"][:10]
    answer = copy.deepcopy(main)
    for field, (lossy, kept) in exact["fields"].items():
        holder, key = (answer["findings"][0], field.removeprefix("finding.")) if field.startswith("finding.") else (answer, field)
        if holder.get(key) != _for_merge(lossy, merge):
            raise AssertionError(f"main no longer reads {name!r} as recorded ({exact['why']}): {key} is {holder.get(key)!r}")
        holder[key] = _for_merge(kept, merge)
    return answer


def _own_values(signature_id: str) -> tuple[str, str, str]:
    """Read the severity and confidence signatures.yml gives a signature, and the remediation a commit's finding takes."""
    own = {signature["id"]: signature for group in load_signatures().values() for signature in group}[signature_id]
    return own["severity"], own["confidence"], "report"


def _stopped_alike(answer: dict) -> dict:
    """Read the probe's answer, a scan stopped for want of a scratch folder written as main's raise is. Takes the
    answer. Returns it."""
    return {"error": _SCAN_STOPPED} if answer.get("error", "").startswith(_NO_SCRATCH) else answer


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class GitHistoryMatchesMain(GitSandbox, ProbeCase):
    maxDiff = None

    def test_the_matcher_reads_each_history_as_main_reads_it(self):
        signatures = load_signatures()
        requests, expected, names = [], [], []
        for name, repo, fields in history_cases(self):
            for exec_sink in (False, True):
                expected.append(_main_run(repo, fields, signatures, exec_sink, self.root))
                requests.append({"kind": "git-history", "repo": str(repo), "exec_sink": exec_sink, "limits": fields.get("limits", {}),
                                 "merge_scope": fields.get("merge_scope"), "exclude_dirs": sorted(ScanOptions().exclude_dirs),
                                 "scratch_blocked": bool(fields.get("scratch_blocked"))})
                names.append(name)
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.root)}):
            answers = self.probe(requests)
        for name, request, answer, main in zip(names, requests, answers, expected):
            with self.subTest(case=name, exec_sink=request["exec_sink"]):
                rebuilt, commit_payloads = _commit_payloads_apart(_stopped_alike(answer))
                self.assertEqual(*_resolution_wrote_apart(name, rebuilt, _read_exactly(name, main)))
                self.assertTrue(all((finding["severity"], finding["confidence"], finding["remediation"]) == _own_values(finding["signature_id"])
                                    for finding in commit_payloads), commit_payloads)
                self.assertEqual(commit_payloads, [])
        scanned = [main for main in expected if "error" not in main]
        found = {finding["signature_id"] for main in scanned for finding in main["findings"]}
        self.assertEqual(found, {"evil-merge", "evil-merge-loader", "evil-merge-payload"})
        kinds = ("read_errors", "notes", "merges_left_unchecked", "replay_warnings")
        self.assertTrue(all(any(main[key] for main in scanned) for key in kinds))
        self.assertIn({"error": _SCAN_STOPPED}, expected)
        openings = {finding["evidence"].split("; ")[0].split(" ", 1)[1]
                    for main in scanned for finding in main["findings"] if "neither side had" in finding["evidence"]}
        self.assertTrue({"new file(s) this merge added that neither side had",
                         "file(s) where this merge added lines neither side had",
                         "file(s) where this merge added lines neither side had, 1 of them new files"} <= openings, openings)
    def test_the_engine_names_each_commit_that_wrote_a_payload(self):
        """The engine takes each written version's verdict from its judgement of the stored versions, and names the
        commit that wrote a payload on exactly the cases the rebuild lists."""
        tool = built_example("saw-engine", "scan_local_probe")
        config = self.root / "saw.yml"
        config.write_text("{}\n")
        home = self.root / "engine-home"
        home.mkdir()
        wrote_payloads = set()
        for name, repo, _fields in history_cases(self):
            request = {"patterns": [str(repo)], "config": str(config), "matchers": ["content", "npm-manifest", "git-history"],
                       "exclude_dirs": sorted(ScanOptions().exclude_dirs), "date_findings": False, "registry": False,
                       "history": False, "now": [0, 0]}
            answer = subprocess.run([str(tool)], input=json.dumps(request), capture_output=True, text=True, check=True,
                                    env={**os.environ, "HOME": str(home), "TMPDIR": str(self.root)})
            found = [finding for result in json.loads(answer.stdout) for finding in result["findings"]
                     if finding.get("vector") == "commit-payload"]
            with self.subTest(case=name):
                self.assertTrue(all((finding["severity"], finding["confidence"], finding["remediation"])
                                    == _own_values(finding["signature_id"]) for finding in found), found)
            wrote_payloads |= {name} if found else set()
        self.assertEqual(wrote_payloads, COMMIT_WROTE_PAYLOAD)


if __name__ == "__main__":
    unittest.main()
