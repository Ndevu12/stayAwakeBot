"""The engine's judge turns what an examination found into the result main's finalize gives."""
import copy
import json
import subprocess
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import scanner
from stayawake.bots.security.models import Finding, Severity
from tests.support.rust_probe import built_example

COMMIT = "ab" * 20
OTHER_COMMIT = "cd" * 20
SIGNATURES = [
    {"id": "sig-confirmed", "matcher": "content"},
    {"id": "sig-heuristic", "matcher": "content", "confidence": "heuristic"},
    {"id": "sig-residue", "matcher": "filename", "confidence": "residue"},
    {"id": "sig-informational", "matcher": "filename", "confidence": "informational"},
    {"id": "sig-installed", "matcher": "npm-manifest", "confidence": "heuristic", "confidence_when_installed": "confirmed"},
    {"id": "sig-commit", "matcher": "git-history"},
    {"id": "sig-evidence", "matcher": "content"},
    {"id": 123, "matcher": "content", "confidence": "heuristic"},
]


def found(signature: str, path: str, severity=Severity.HIGH, **fields) -> Finding:
    """Make a finding. Takes its signature, path, severity and other fields. Returns it."""
    return Finding(signature_id=signature, category="test", severity=severity, path=path, description="d", **fields)


ORDERED = {
    "content": [found("sig-confirmed", "b.js", Severity.MEDIUM), found("sig-heuristic", "a.js"), found("sig-unknown", "c.js")],
    "filename": [found("sig-residue", "a.js"), found("sig-informational", "i.txt"), found("sig-confirmed", "z.js", Severity.CRITICAL)],
    "dependency-audit": [found("sig-confirmed", "lock", Severity.MEDIUM, advisory_only=True),
                         found("sig-confirmed", "a-lock", Severity.CRITICAL, advisory_only=True)],
    "not-in-order": [found("sig-confirmed", "never.js")],
}
ALLOWED = {
    "content": [found("sig-confirmed", "x.js"), found("sig-heuristic", "src/a.js"), found("sig-heuristic", "lib/a.js"),
                found("sig-evidence", "e1", evidence="exact"), found("sig-evidence", "e2", evidence="other"),
                found("sig-evidence", "e3")],
    "git-history": [found("sig-commit", "h1", commit_sha=COMMIT), found("sig-commit", "h2", commit_sha=OTHER_COMMIT),
                    found("sig-commit", "h3")],
}
RULES = [
    {"signature": "sig-confirmed"},
    {"signature": "sig-heuristic", "path_glob": "src/*.js"},
    {"signature": "sig-commit", "commit": COMMIT.upper()},
    {"signature": "sig-evidence", "evidence": "exact"},
    {"signature": "sig-evidence", "evidence": None},
    {"path_glob": "*"},
    "not a rule",
    {"signature": "sig-heuristic", "reason": "kept", "Zed": 1},
    {"signature": "sig-heuristic", "reason": "kept", "Zed": 1},
    {"signature": None, "bogus": True},
    {"bogus": 1},
]
MERGED = [found("sig-commit", "m", commit_sha=sha, vector="evil-merge", remediation=how)
          for sha, how in ((COMMIT, "report"), (COMMIT, "report"), (OTHER_COMMIT, "report"), ("ef" * 20, "manual"))]
CASES = {
    "a heuristic finding alone is suspicious": {"by_matcher": {"content": [found("sig-heuristic", "h.js")]}, "order": ["content"]},
    "a signature with a numeric id keeps its grade": {"by_matcher": {"content": [found(123, "n.js")]}, "order": ["content"]},
    "orders, grades and routes": {"by_matcher": ORDERED, "order": ["content", "filename", "dependency-audit", "absent"]},
    "the allowlist accepts by each field a rule gives": {"by_matcher": ALLOWED, "order": ["content", "git-history"],
                                                         "allowlist": RULES},
    "a signature states its grade inside installed packages": {
        "by_matcher": {"npm-manifest": [found("sig-installed", "node_modules/x/package.json"),
                                        found("sig-installed", "package.json"), found("sig-installed", "node_modules")]},
        "order": ["npm-manifest"]},
    "what was not read is named": {"by_matcher": {}, "order": [], "coverage_notes": ["read part", "read part"],
                                   "read_errors": ["g", "a", "b", "a", "f", "e", "d", "c"],
                                   "merges": ["m1: timed out", "m2: timed out", "m1: timed out"]},
    "merges that carry a payload are named": {"by_matcher": {"git-history": MERGED}, "order": ["git-history"]},
    "a checkout's residue and kept copies are judged": {
        "by_matcher": {"content": [found("sig-confirmed", ".saw/rollback/a.js"), found("sig-confirmed", "b.js", Severity.LOW)]},
        "order": ["content"],
        "checkout": {"residue": found("sig-residue", "left.js", Severity.CRITICAL, confidence="residue"),
                     "repository": {"kept_copies": [(".saw/rollback/a.js", True), (".saw/rollback/c.js", False),
                                                    (".saw/rollback/d.js", False)],
                                    "history_note": "2 earlier commits were not read."}}},
    "a checkout whose kept copies git cannot list errors": {
        "by_matcher": {}, "order": [], "merges": ["m1: timed out"],
        "checkout": {"residue": None, "repository": {"kept_copies": None, "history_note": None}}},
    "an unreadable path is named before the kept copies": {
        "by_matcher": {}, "order": [], "read_errors": ["x"],
        "checkout": {"residue": None, "repository": {"kept_copies": None, "history_note": None}}},
    "every copy kept is fixed": {
        "by_matcher": {}, "order": [],
        "checkout": {"residue": None, "repository": {"kept_copies": [("k", True)], "history_note": None}}},
    "a folder that is not a repository is judged without its history": {
        "by_matcher": {}, "order": [], "checkout": {"residue": found("sig-residue", "r", confidence="residue"), "repository": None}},
}


def mains_result(case: dict) -> dict:
    """Finalize a case with main's scanner. Takes the case. Returns the result main prints."""
    checkout = case.get("checkout")
    repository = (checkout or {}).get("repository")
    with ExitStack() as patches:
        if checkout is not None:
            patches.enter_context(mock.patch.object(scanner, "_cleanup_residue", lambda _root: copy.deepcopy(checkout["residue"])))
        if repository is not None:
            copies = repository["kept_copies"]
            kept = None if copies is None else [SimpleNamespace(path=path, fix_committed=fixed) for path, fixed in copies]
            patches.enter_context(mock.patch.object(scanner.kept_copies, "proven", lambda _root: kept))
            patches.enter_context(mock.patch.object(scanner, "_history_scope_note", lambda _root: repository["history_note"]))
        result = scanner.finalize("repo", "local", copy.deepcopy(case["by_matcher"]), case["order"], case.get("read_errors", []),
                                  case.get("coverage_notes", []), SimpleNamespace(date_findings=False),
                                  None if checkout is None else "repo", case.get("allowlist", []), SIGNATURES,
                                  repository is not None, merges_left_unchecked=case.get("merges", []))
    return ids_as_text(json.loads(json.dumps(result.to_dict())))


def ids_as_text(result: dict) -> dict:
    """Turn each finding's signature id into text. Takes a result. Returns it."""
    for kind in ("findings", "advisories", "informational"):
        for finding in result.get(kind, []):
            finding["signature_id"] = str(finding["signature_id"])
    return result


def request(case: dict) -> dict:
    """Build the judge probe's request for a case. Takes the case. Returns the request."""
    checkout = case.get("checkout")
    if checkout is not None:
        repository = checkout["repository"]
        checkout = {"residue": checkout["residue"].to_dict() if checkout["residue"] else None,
                    "repository": repository and {
                        "kept_copies": None if repository["kept_copies"] is None else
                        [{"path": path, "fix_committed": fixed} for path, fixed in repository["kept_copies"]],
                        "history_note": repository["history_note"]}}
    evidence = {"target": "repo", "source": "local", "matcher_order": case["order"],
                "by_matcher": {name: [{**f.to_dict(), "signature_id": str(f.signature_id)} for f in findings]
                               for name, findings in case["by_matcher"].items()},
                "read_errors": case.get("read_errors", []), "coverage_notes": case.get("coverage_notes", []),
                "merges_left_unchecked": case.get("merges", []), "checkout": checkout}
    return {"evidence": evidence, "allowlist": case.get("allowlist", []), "signatures": SIGNATURES}


class TheJudgeAnswersAsMainFinalizes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "judge_probe")

    def test_every_case_is_judged_as_main_judges_it(self):
        names = list(CASES)
        lines = "\n".join(json.dumps(request(CASES[name])) for name in names)
        answers = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(len(answers), len(names))
        for name, answer in zip(names, answers):
            with self.subTest(case=name):
                self.assertEqual(json.loads(answer), mains_result(CASES[name]))


if __name__ == "__main__":
    unittest.main()
