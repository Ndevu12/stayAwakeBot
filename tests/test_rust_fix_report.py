"""The Rust fix report gives main's documents, rendered text, branch names and arrival records for
the same inputs. Main's emoji headings compare equal to the render kit's warning icon."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security.models import Severity
from stayawake.bots.security.pr import arrival_record as record
from stayawake.bots.security.pr import branches, outcome, render
from stayawake.bots.security.pr.resolve import ArrivedFile, DeliveryQuestion
from stayawake.core import proposal
from tests.support.rust_probe import ProbeCase

ICON_FOR_MAINS_EMOJI = {"\N{WRENCH}": "⚠", "\N{POLICE CARS REVOLVING LIGHT}": "⚠"}
UNSAFE = "a\nb\x1b[31m::set-output ##[error]‮`x`"
A, B, C = "a" * 40, "b" * 40, "c" * 64


def _icons(text: str) -> str:
    for emoji, icon in ICON_FOR_MAINS_EMOJI.items():
        text = text.replace(emoji, icon)
    return text


def _reason(spec: dict) -> outcome.Reason:
    return outcome.Reason(outcome.Cause(spec["cause"]), spec.get("detail", ""), spec.get("subjects", ""), spec.get("said", ""))


def _main_outcome(request: dict) -> dict:
    try:
        if request["build"] == "refused":
            built = outcome.refused(request["repository"], outcome.Cause(request["cause"]), request.get("detail", ""), request.get("subjects", ""),
                                    request.get("recovery", ""), tuple(_reason(r) for r in request.get("also", [])))
        else:
            branches_ = [outcome.BranchResult(b["name"], b["force_updated"], _reason(b["reason"]) if b.get("reason") else None) for b in request["branches"]]
            built = outcome.amended(request["repository"], request.get("commit", ""), branches_, [_reason(r) for r in request.get("reasons", [])],
                                    request.get("removed", []), request.get("recovery", ""))
    except ValueError:
        return {"error": True}
    if "checkout" in request:
        built = outcome.with_checkout(built, request["checkout"], settled=request.get("settled", True))
    built = outcome.with_reasons(built, [_reason(r) for r in request.get("more_reasons", [])])
    return {"line": outcome.render_amend_line(built), "needs_review": built.needs_review, "completed": built.completed}


def _item(spec: dict) -> SimpleNamespace:
    return SimpleNamespace(**{"path": "", "line": None, "signature_id": "", "reason": "", "action": "", **spec})


def _finding(spec: dict) -> SimpleNamespace:
    full = {"path": "", "line": None, "signature_id": "", "severity": "high", "confidence": "heuristic", "package": None, "dependency_state": None,
            "fix_command": None, **spec}
    return SimpleNamespace(**{**full, "severity": Severity[full["severity"].upper()]})


def _main_text(request: dict):
    ask, limit = request["ask"], request.get("limit", 20)
    items = [_item(i) for i in request.get("items", [])]
    found = {key: [_finding(f) for f in request.get(key, [])] for key in ("findings", "suspicious", "advisories")}
    if ask == "amend_line":
        return _main_outcome(request)
    if ask == "names_that_fit":
        return outcome.names_that_fit(request["names"], limit)
    if ask == "manual":
        return render.manual_review_lines(items, limit)
    if ask == "computed":
        return render.computed_review_lines(items, limit)
    if ask == "suspicious":
        return render.suspicious_review_lines(found["findings"], limit)
    if ask == "submit":
        fields = {k: request.get(k) for k in ("kind", "action", "number", "fork_slug", "issue_note", "push_reason", "pr_reason")}
        result = proposal.SubmitResult(**fields, url=request.get("url", ""), patch_path=Path(request["patch_path"]) if request.get("patch_path") else None)
        return render._render_submit(result, slug=request["slug"], base=request["base"], partial=request.get("partial", False), branch=request.get("branch", ""))
    if ask == "passed_over":
        return render.passed_over_lines(slug=request["slug"], base=request["base"], branch=request["branch"])
    if ask == "pr_body":
        changes = [SimpleNamespace(**c) for c in request.get("changes", [])]
        body = render._pr_body(request["slug"], changes, [_item(i) for i in request.get("computed", [])], found["suspicious"],
                               [_item(i) for i in request.get("manual", [])], found["findings"], found["advisories"], request.get("base", ""))
        # main says a partial fix removes everything.
        return _icons(body.replace("This removes it from", "This removes only some of the files with it from") if request.get("manual") else body)
    if ask == "issue":
        spec = render._issue_spec(request["owner"], request["name"], found["findings"])
        return {"title": spec.title, "body": spec.body, "label": spec.label}
    raise AssertionError(ask)


def _amend_requests() -> list[dict]:
    requests = [{"build": "refused", "repository": "o/r", "cause": cause.value, "detail": "3", "subjects": "x, y", "also": [{"cause": "forks-exist", "said": UNSAFE}]}
                for cause in outcome.Cause]
    requests += [{"build": "refused", "repository": UNSAFE, "cause": cause.value} for cause in outcome.Cause]
    moved, left = {"name": "main", "force_updated": True}, {"name": "dev\n", "force_updated": False, "reason": {"cause": "push-refused", "said": "nope"}}
    requests += [
        {"build": "refused", "repository": "o/r", "cause": "no-confirmed-payload"},
        {"build": "refused", "repository": "o/r", "cause": "no-remote", "recovery": "/tmp/saved", "checkout": ["took it out", UNSAFE], "settled": False},
        {"build": "amended", "repository": "o/r", "branches": []},
        {"build": "amended", "repository": "o/r", "commit": "abc123", "branches": [moved], "removed": [f"p{n}" for n in range(7)]},
        {"build": "amended", "repository": "o/r", "branches": [moved], "removed": ["one", UNSAFE], "reasons": [{"cause": "tags-at-replaced-commit", "detail": "v1"}]},
        {"build": "amended", "repository": "o/r", "commit": "c", "branches": [moved, left], "removed": ["kept-out"], "recovery": "/r"},
        {"build": "amended", "repository": "o/r", "branches": [left, {"name": "x", "force_updated": False}], "checkout": [], "settled": True},
        {"build": "amended", "repository": "o/r", "branches": [moved], "reasons": [{"cause": "previous-objects-uncollected"}], "more_reasons": [{"cause": "arrivals-kept", "detail": "2"}]},
        {"build": "amended", "repository": "o/r", "branches": [moved], "checkout": ["c"], "settled": False},
    ]
    return [{"ask": "amend_line", **r} for r in requests]


def _text_requests() -> list[dict]:
    items = [{"path": "a.js", "line": 3, "reason": "r" * 50, "action": "git show x"}, {"path": UNSAFE, "line": 0, "reason": "why", "action": ""},
             {"path": "b", "signature_id": "sig`x"}]
    suspicious = [{"path": f"s{n}.js", "line": n, "signature_id": f"sig-{n}"} for n in range(53)]
    deps = [{"package": "evil", "dependency_state": "malicious", "fix_command": "npm rm evil"}, {"package": "evil", "dependency_state": "malicious"},
            {"package": "old", "dependency_state": "vulnerable", "fix_command": "npm i old@2"}, {"package": "", "dependency_state": "malicious"},
            {"package": "x", "dependency_state": "other"}]
    findings = [{"path": "h.js", "severity": "low"}, {"path": "c.js", "line": 9, "severity": "critical", "confidence": "confirmed", "signature_id": "worm"}]
    requests = [{"ask": "names_that_fit", "names": names, "limit": room} for names, room in [
        (["a", "b", "a", "c"], 120), ([f"name-{n}" for n in range(40)], 60), (["x" * 200, "y"], 50), (["x" * 200], 3), ([], 10)]]
    for ask in ("manual", "computed"):
        requests += [{"ask": ask, "items": []}, {"ask": ask, "items": items}, {"ask": ask, "items": items, "limit": 1}]
    requests += [{"ask": "suspicious", "findings": []}, {"ask": "suspicious", "findings": suspicious}, {"ask": "suspicious", "findings": suspicious[:2], "limit": 5}]
    requests += [{"ask": "passed_over", "slug": "o/r", "base": "main", "branch": chosen, "passed": branches.passed_over_fix_branches("main", chosen)}
                 for chosen in ("security/auto-clean-main", "security/auto-clean-main-2", "security/auto-clean-main-4", "elsewhere")]
    base_submit = {"ask": "submit", "slug": "o/r", "base": "main", "url": "https://x/1", "number": 7, "fork_slug": "me/r"}
    kinds = [{"kind": "pr"}, {"kind": "pr", "action": "updated"}, {"kind": "pr-create-failed"}, {"kind": "pr-create-failed", "pr_reason": "actions-may-not-open-pull-requests"},
             {"kind": "fork-pr"}, {"kind": "fork-pr", "action": "updated"}, {"kind": "fork-not-ready"}, {"kind": "fork-pr-create-failed"},
             {"kind": "fork-pr-create-failed", "fork_slug": None}, {"kind": "floor"}, {"kind": "floor", "patch_path": "/w/fix.patch"},
             {"kind": "floor", "issue_note": "opened issue #4"}, {"kind": "floor", "patch_path": "/w/fix.patch", "issue_note": "note"}]
    kinds += [{"kind": "floor", "push_reason": reason, **extra} for reason in ("workflow_scope", "signed_commits", "private_email", "occupied", "forbidden",
                                                                               "network", "auth", "unknown") for extra in ({}, {"patch_path": "/p.patch"})]
    requests += [{**base_submit, **kind, "partial": partial, "branch": branch} for kind in kinds for partial in (False, True) for branch in ("", "security/auto-clean-main")]
    changes = [{"action": "remove-file", "path": f"f{n}"} for n in range(203)]
    for computed, manual, sus in [([], [], []), (items, [], []), ([], items, []), (items, items, suspicious), ([], [], suspicious[:3])]:
        for change_list, base in [([], ""), (changes[:2], "main"), (changes, "dev`x")]:
            requests.append({"ask": "pr_body", "slug": "o/r`", "changes": change_list, "computed": computed, "manual": manual, "suspicious": sus,
                             "findings": deps if manual else [], "advisories": deps[2:] if computed else [], "base": base})
    requests += [{"ask": "issue", "owner": "o", "name": "r", "findings": f} for f in (findings, findings * 30, [])]
    return requests


def _branch_requests() -> list[dict]:
    texts = ["main", "feature/x", "  a  b  ", "..hidden..", "a..b", "a--b", "-_.", "", "ünï code/ok", "x" * 80, "a...b", ".a-.b_", "\ta\tb"]
    requests = [{"ask": "segment", "text": t, "limit": limit, "fallback": "base"} for t in texts for limit in (60, 5)]
    requests += [{"ask": "fix_branch", "base": b} for b in texts + ["security/auto-clean", "origin/security/auto-clean-main", "security/auto-clean-a--b",
                                                                   "security/auto-clean-", "security/auto-clean-main-2", "security/auto-cleanx"]]
    name = "security/auto-clean-main"
    for existing, forward in [([], []), ([name], []), ([name], [name]), ([name, name + "-2"], [name + "-2"]),
                              ([name] + [f"{name}-{n}" for n in range(2, 21)], []), ([name, name + "-2"], [])]:
        for limit in (20, 2):
            requests.append({"ask": "choose", "base": "main", "existing": existing, "fast_forwardable": forward, "limit": limit, "other": name + "-3"})
    return requests


def _main_branches(request: dict):
    if request["ask"] == "segment":
        from stayawake.lib.git.naming import ref_safe_segment
        return ref_safe_segment(request["text"], limit=request["limit"], fallback=request["fallback"])
    if request["ask"] == "fix_branch":
        return {"branch": branches.fix_branch_for(request["base"]), "is_fix_branch": branches.is_fix_branch(request["base"])}
    existing, forward, limit = set(request["existing"]), set(request["fast_forwardable"]), request["limit"]
    chosen = branches.choose_fix_branch(request["base"], exists=existing.__contains__, fast_forwardable=forward.__contains__, limit=limit)
    return {"chosen": chosen, "passed_over": branches.passed_over_fix_branches(request["base"], chosen, limit=limit),
            "passed_over_other": branches.passed_over_fix_branches(request["base"], request["other"], limit=limit)}


class FixReportTextAsMains(ProbeCase):
    package = "saw-present"
    example = "fix_report_text_probe"
    maxDiff = None

    def test_amend_lines_and_needs_review_match_mains(self):
        requests = _amend_requests()
        self.assertEqual(self.probe(requests), [_main_text(r) for r in requests])

    def test_review_lists_submit_lines_and_bodies_match_mains(self):
        requests = _text_requests()
        for request, rust in zip(requests, self.probe(requests)):
            self.assertEqual(rust, _main_text(request), request)


class FixBranchNamesAsMains(ProbeCase):
    package = "saw-act"
    example = "fix_branches_probe"
    maxDiff = None

    def test_branch_names_match_mains(self):
        requests = _branch_requests()
        for request, rust in zip(requests, self.probe(requests)):
            self.assertEqual(rust, _main_branches(request), request)


def _delivery(spec: dict) -> DeliveryQuestion:
    return DeliveryQuestion(spec["commit"], spec.get("date", "2026-01-01"), spec.get("subject", "s"), tuple(spec.get("removing", [])),
                            tuple(ArrivedFile(p, b) for p, b in spec.get("files", [])), recorded=spec.get("recorded", False),
                            known_as=tuple(spec.get("known_as", [])))


def _delivery_json(question: DeliveryQuestion) -> dict:
    return {"commit": question.commit, "date": json.dumps(question.date), "subject": json.dumps(question.subject),
            "removing": [json.dumps(p) for p in question.removing], "files": [[json.dumps(f.path), f.blob] for f in question.files],
            "recorded": question.recorded, "known_as": list(question.known_as)}


def _decision_json(decision: record.Decision) -> dict:
    return {"path": json.dumps(decision.path), "blob": decision.blob, "forms": list(decision.forms), "decision": decision.decision}


def _main_record(request: dict, home: Path):
    op, slug = request["op"], request.get("slug", "")
    shown = lambda path: str(Path(path).relative_to(home))  # noqa: E731
    deliveries = [_delivery(d) for d in request.get("deliveries", [])]
    decisions = [record.Decision(d["path"], d["blob"], tuple(d["forms"]), d["decision"]) for d in request.get("decisions", [])]
    if op == "write":
        written = record.write(home / request["folder"], deliveries)
        return shown(written) if written else None
    if op == "read_all":
        records, unreadable = record.read_all(slug)
        return {"records": [{"source": shown(r.source), "deliveries": [_delivery_json(q) for q in r.deliveries]} for r in records],
                "unreadable": [shown(p) for p in unreadable]}
    if op == "keep_only":
        return record.keep_only(record.Record(home / request["source"], ()), deliveries)
    if op == "read_decisions":
        found, read = record.read_decisions(slug)
        return {"decisions": [_decision_json(d) for d in found], "read": read}
    if op == "add_decisions":
        return record.add_decisions(slug, decisions)
    if op == "keep_decisions":
        return record.keep_decisions(slug, decisions)
    saved = record.saved_state(slug)
    if saved is None:
        return None
    changed = record.keep_decisions(slug, decisions)
    wrote = record.write(home / request["folder"], deliveries) is not None
    return {"saved": sorted(shown(p) for p in saved), "changed": changed, "wrote": wrote, "put_back": record.put_back(slug, saved)}


def _snapshot(home: Path) -> dict:
    return {str(p.relative_to(home)): (os.readlink(p) if p.is_symlink() else p.read_bytes().decode("utf-8", "replace"))
            for p in sorted(home.rglob("*")) if p.is_file() or p.is_symlink()}


AMEND = "saw/amend/o-r"
GOOD = {"commit": A, "date": "2026-01-01", "subject": "café ☃", "removing": ["evil.js"], "files": [["x.js", B], ["yé.js", C]], "known_as": [C]}
SEEDS = {
    f"{AMEND}/run-a/arrivals.json": json.dumps({"format": 1, "deliveries": [GOOD]}),
    f"{AMEND}/run-b/arrivals.json": json.dumps({"format": True, "deliveries": [{**GOOD, "known_as": None}]}),
    f"{AMEND}/run-c/arrivals.json": json.dumps({"format": 1.0, "deliveries": [{k: v for k, v in GOOD.items() if k != "known_as"}]}),
    f"{AMEND}/run-d/arrivals.json": json.dumps({"format": 2, "deliveries": []}),
    f"{AMEND}/run-e/arrivals.json": json.dumps({"format": 1, "deliveries": [{**GOOD, "commit": A.upper()}]}),
    f"{AMEND}/run-f/arrivals.json": json.dumps({"format": 1, "deliveries": [{**GOOD, "files": [["", B]]}]}),
    f"{AMEND}/run-g/arrivals.json": "﻿" + json.dumps({"format": 1, "deliveries": []}),
    f"{AMEND}/run-h/arrivals.json": "{not json",
    f"{AMEND}/run-i/arrivals.json": json.dumps([1]),
    f"{AMEND}/run-j/arrivals.json": json.dumps({"format": 1, "deliveries": {}}),
    f"{AMEND}/run-l/arrivals.json": json.dumps({"format": 1, "deliveries": [{**GOOD, "commit": B, "date": "\ud800", "subject": "s\udfff",
                                                                          "removing": ["r\ud83d"], "files": [["p\udc00", C]]}]}),
    f"{AMEND}/run-m/arrivals.json": json.dumps({"format": 1, "deliveries": [{**GOOD, "commit": "a" * 39 + "\ud800"}]}),
    f"{AMEND}/run-n/arrivals.json": '{"format": 2, "deliveries": 5, "format": 1, "deliveries": []}',
    f"{AMEND}/run-o/arrivals.json": '{"format": 1, "deliveries": [], "format": 2}',
    f"{AMEND}/.run-k/arrivals.json": json.dumps({"format": 1, "deliveries": [{**GOOD, "files": [["z", "b" * 39]]}]}),
}


def _in_stored_form(text: str) -> str:
    """Write each seeded delivery's files in the record's stored form, hand-written texts left alone."""
    try:
        seed = json.loads(text)
    except ValueError:
        return text
    if text.count('"format"') != 1 or not isinstance(seed, dict) or not isinstance(seed.get("deliveries"), list):
        return text
    for delivery in seed["deliveries"]:
        delivery["files"] = [{"path": path, "blob": blob} for path, blob in delivery.get("files", [])]
    return json.dumps(seed)


SEEDS = {name: _in_stored_form(text) for name, text in SEEDS.items()}
DECISION = {"path": "x.js", "blob": B, "forms": [A, C], "decision": "keep"}


def _record_requests() -> list[dict]:
    later = {**GOOD, "files": [["yé.js", C], ["w.js", B]], "known_as": [B]}
    return [
        {"op": "read_all", "slug": "o/r"}, {"op": "read_all", "slug": "absent"}, {"op": "read_decisions", "slug": "o/r"},
        {"op": "write", "folder": f"{AMEND}/run-new", "deliveries": [GOOD, {**GOOD, "commit": B}]},
        {"op": "write", "folder": f"{AMEND}/run-new", "deliveries": [later]},
        {"op": "write", "folder": f"{AMEND}/run-h", "deliveries": [GOOD]},
        {"op": "write", "folder": f"{AMEND}/run-l", "deliveries": [{**GOOD, "commit": B, "files": [["q", C]]}]},
        {"op": "keep_only", "source": f"{AMEND}/run-a/arrivals.json", "deliveries": [{**GOOD, "files": []}, later]},
        {"op": "keep_only", "source": f"{AMEND}/run-c/arrivals.json", "deliveries": [{**GOOD, "files": []}]},
        {"op": "keep_only", "source": f"{AMEND}/run-gone/arrivals.json", "deliveries": []},
        {"op": "add_decisions", "slug": "o/r", "decisions": [DECISION, {**DECISION, "path": "y"}]},
        {"op": "add_decisions", "slug": "o/r", "decisions": [{**DECISION, "decision": "take-out"}, {**DECISION, "blob": C}]},
        {"op": "read_decisions", "slug": "o/r"},
        {"op": "save_then_put_back", "slug": "o/r", "decisions": [], "folder": f"{AMEND}/run-z", "deliveries": [GOOD]},
        {"op": "read_all", "slug": "o/r"}, {"op": "keep_decisions", "slug": "o/r", "decisions": [DECISION]},
        {"op": "read_decisions", "slug": ""}, {"op": "keep_decisions", "slug": "", "decisions": []}, {"op": "read_decisions", "slug": ""},
    ]


REPEATED_DECISION_KEY = '{"format": 1, "decisions": [{"path": "x", "blob": "%s", "forms": ["%s"], "decision": "maybe", "decision": "keep"}]}' % (B, A)
DECIDED_SEEDS = [REPEATED_DECISION_KEY, REPEATED_DECISION_KEY.replace('"keep"', '"no"'),
    {"format": 1, "decisions": [{**DECISION, "decision": "maybe"}]}, {"format": 1, "decisions": [{**DECISION, "forms": []}]},
    {"format": True, "decisions": [DECISION]}, {"format": 1, "decisions": "no"}, [DECISION],
    {"format": 1, "decisions": [{**DECISION, "path": "x\ud800"}]},
]


class ArrivalRecordAsMains(ProbeCase):
    package = "saw-act"
    example = "fix_branches_probe"
    maxDiff = None

    def _room(self, seeds: dict) -> Path:
        home = Path(tempfile.mkdtemp(prefix="arrivals-")).resolve()
        self.addCleanup(shutil.rmtree, home, True)
        for name, body in seeds.items():
            (home / name).parent.mkdir(parents=True, exist_ok=True)
            (home / name).write_text(body, encoding="utf-8")
        return home

    def _both(self, seeds: dict, requests: list[dict], link: bool = False):
        rooms = [self._room(seeds), self._room(seeds)]
        if link:
            for room in rooms:
                (room / AMEND / "decided.json").symlink_to(Path("run-a") / "arrivals.json")
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(rooms[0]), "HOME": str(rooms[0])}):
            mains = [_main_record(r, rooms[0]) for r in requests]
        rust = self.probe([{"ask": "record", "home": str(rooms[1]), **r} for r in requests])
        for request, main, answer in zip(requests, mains, rust):
            if request["op"] == "save_then_put_back" and answer:
                answer["saved"] = sorted(answer["saved"])
            self.assertEqual(answer, main, request)
        self.assertEqual(_snapshot(rooms[1]), _snapshot(rooms[0]))

    def test_records_and_decisions_are_read_and_written_as_mains(self):
        self._both(SEEDS, _record_requests())

    def test_unreadable_decision_stores_read_as_mains(self):
        for seed in DECIDED_SEEDS:
            self._both({**SEEDS, f"{AMEND}/decided.json": seed if isinstance(seed, str) else json.dumps(seed)},
                       [{"op": "read_decisions", "slug": "o/r"}, {"op": "add_decisions", "slug": "o/r", "decisions": [DECISION]}])

    def test_a_linked_decision_store_is_refused_as_mains(self):
        self._both(SEEDS, [{"op": "read_decisions", "slug": "o/r"}, {"op": "add_decisions", "slug": "o/r", "decisions": [DECISION]},
                           {"op": "keep_decisions", "slug": "o/r", "decisions": [DECISION]}], link=True)
