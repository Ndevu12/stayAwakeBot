"""The Rust live clean and remediator act as main's do: the same findings and repositories, the same
result, the same files, index and branches left in the working copy, and the same lines and outcomes."""
import json
import os
import shutil
import subprocess
import types
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import kept_copies, remediator
from stayawake.bots.security.pr.fix_verdict import Checkout, Grade
from stayawake.bots.security.remediation import git_settings, live, manifest, oracle, preserve
from stayawake.bots.security.targets import ScanOptions
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.test_rust_remediation_gates import BANG, CLEAN, PAYLOAD

STAMP = "2026-01-02-030405"
MARK = (BANG + "'").encode()
EXCLUDED = [".git", "node_modules", "dist", "build"]
PATH_KEYS = ("left_alone", "removed", "stripped", "absent", "unread", "refused", "staged", "unstaged", "cleared", "still_in")
UNDECODABLE = os.fsdecode(b"n\xffame.js")
UNDECODABLE_WORK = os.fsdecode(b"w\xfeork.txt")


def _sample(content, path, payload, allowlist, opts, is_symlink=False):
    """The judge both sides share: confirms the payload sample, and cannot judge content marked BROKEN."""
    if b"BROKEN" in content:
        return oracle.SCAN_ERROR
    return ("payload-link" if is_symlink else "payload") if MARK in content else None


def _scan(target, signatures, allowlist):
    """The scan both sides share: every regular file, sorted, the left-out folders skipped unless read whole."""
    root, within = Path(target.root), target.within
    found, unread = [], False

    def walk(folder: Path):
        nonlocal unread
        for path in sorted(folder.iterdir()):
            if path.is_symlink():
                continue
            if path.is_dir():
                if path.name != ".git" and (within or path.name not in target.opts.exclude_dirs):
                    walk(path)
                continue
            data = path.read_bytes()
            unread |= b"BROKEN" in data
            rel = path.relative_to(root).as_posix()
            dependency = b"MALICIOUS-DEP" in data
            kind = (("confirmed", "manual") if dependency else ("confirmed", "remove-file") if MARK in data
                    else ("heuristic", "remove-file") if b"HEURISTIC" in data else ("confirmed", "report") if b"REPORTED" in data
                    else None)
            extra = ({"dependency_state": manifest.MALICIOUS, "package_name": "evil-pkg", "package": "evil-pkg@1.0.0"}
                     if dependency else {})
            if kind:
                shown = rel.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
                found.append(types.SimpleNamespace(path=rel, signature_id="payload", category="worm", severity="critical",
                                                   description=f"payload in {shown}", confidence=kind[0], remediation=kind[1],
                                                   **extra))
    walk(root / within if within else root)
    return types.SimpleNamespace(findings=found, error_besides_unchecked_merges=unread)


def _settings(case: dict):
    given = case.get("settings", {})
    return types.SimpleNamespace(**{key: list(given.get(key, [])) for key in
                                    ("stripped", "absent", "unread", "left_reasons", "left_paths")},
                                 confirmed_hook_left=given.get("confirmed_hook_left", False))


def main_checkout(repo: Path, case: dict) -> dict:
    """Clear a checkout with main's live clean, in the form the probe writes."""
    opts = ScanOptions(exclude_dirs=set(case["exclude_dirs"]), max_file_bytes=case.get("max_file_bytes", 2_000_000))
    chosen = case.get("choose")
    with mock.patch.object(live, "content_confirms", _sample), mock.patch.object(oracle, "content_confirms", _sample), \
            mock.patch.object(preserve.time, "strftime", return_value=STAMP), \
            mock.patch.object(kept_copies, "remove_fixed", return_value=tuple(case.get("copies", [[], []]))), \
            mock.patch.object(git_settings, "take_out_payload_settings", return_value=_settings(case)):
        done = live.clean_checkout(repo, opts, {}, [], scan=_scan, keep=tuple(case.get("keep", [])),
                                   base_confirmed=case.get("base_confirmed", False),
                                   remove_lockfiles=case.get("remove_lockfiles", True),
                                   choose_dependencies=None if chosen is None else (lambda _findings: set(chosen)))
    removed, kept = done.removed, done.kept
    return {"confirmed": done.confirmed, "left_alone": done.left_alone, "removed": removed.removed, "stripped": removed.stripped,
            "absent": removed.absent, "unread": removed.unread, "refused": removed.refused,
            "kept": {"branch": kept.branch, "files": kept.files, "reason": kept.reason, "blocked": kept.blocked},
            "scan_error": done.scan_error, "failure": done.failure, "staged": done.staged, "unstaged": done.unstaged,
            "cleared": done.cleared, "index_unread": done.index_unread, "settings_left": done.settings_left,
            "copies_removed": done.copies_removed, "copies_left": done.copies_left,
            "report": None if done.report is None else {"acted": done.report.acted, "trees": done.report.removed_trees},
            "infected": done.infected, "is_unread": done.unread, "still_in": done.still_in, "complete": done.complete}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class LiveCleanMatchesMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-act", "remediation_live_probe")

    def ask(self, requests: list) -> list:
        done = subprocess.run([str(self.probe)], input="\n".join(json.dumps(r) for r in requests), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line) for line in done.stdout.splitlines()]

    def rust_checkout(self, repo: Path, case: dict) -> dict:
        folders = {name: str(self.owned(self.root / f"{repo.name}-{name}")) for name in ("hooks", "neutral", "scratch")}
        for folder in folders.values():
            os.makedirs(folder, exist_ok=True)
        answer = self.ask([{**case, **folders, "op": "checkout", "repo": str(repo), "env": dict(os.environ), "stamp": STAMP}])[0]
        return {**answer, **{key: [json.loads(path) for path in answer[key]] for key in PATH_KEYS if key in answer}}

    def left(self, repo: Path) -> dict:
        """What a run left: the files, every ref, each saved branch's files, the index and the status."""
        files = {p.relative_to(repo).as_posix(): p.read_bytes().decode("latin-1") for p in sorted(repo.rglob("*"))
                 if ".git" not in p.relative_to(repo).parts and p.is_file()}
        refs = self.git(repo, "for-each-ref", "--format=%(refname)").split()
        saved = {ref: self.git(repo, "ls-tree", "-r", ref) for ref in refs if "uncommitted" in ref}
        return {"files": files, "refs": refs, "saved": saved, "index": self.git(repo, "ls-files", "-s"),
                "status": self.git(repo, "status", "--porcelain", "--untracked-files=all")}

    def both(self, build, case: dict, number: int):
        """Build one working copy per side, clear each, and give each side's answer and what it left."""
        main_repo, rust_repo = build(self.new_repo(f"main-{number}")), build(self.new_repo(f"rust-{number}"))
        case = {"exclude_dirs": EXCLUDED, **case}
        mains = (main_checkout(main_repo, case), self.left(main_repo))
        rusts = (self.rust_checkout(rust_repo, case), self.left(rust_repo))
        return mains, rusts

    def infected(self, repo: Path) -> Path:
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "a.js", CLEAN)
        self.write(repo, "src/evil.js", CLEAN + PAYLOAD + "\n")
        self.write(repo, "src/maybe.js", "HEURISTIC\n")
        self.write(repo, "src/told.js", "REPORTED\n")
        self.commit(repo, "init")
        self.write(repo, "a.js", CLEAN + "// edited\n")
        self.write(repo, "notes.txt", "mine\n")
        self.write(repo, "node_modules/pkg/index.js", PAYLOAD + "\n")
        self.write(repo, "dist/out.js", PAYLOAD + "\n")
        self.write(repo, "build/deep/clean.js", CLEAN)
        self.write(repo, "vendor/kept.js", PAYLOAD + "\n")
        return repo

    def staged(self, repo: Path) -> Path:
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "s.js", CLEAN)
        self.write(repo, "h.js", PAYLOAD + "\n")
        self.commit(repo, "init")
        self.write(repo, "s.js", CLEAN + PAYLOAD + "\n")
        self.git(repo, "add", "s.js")
        self.write(repo, "s.js", CLEAN)
        self.write(repo, "h.js", CLEAN)
        return repo

    def clean(self, repo: Path) -> Path:
        self.write(repo, "README.md", "readme\n")
        self.commit(repo, "init")
        return repo

    def unborn(self, repo: Path) -> Path:
        self.write(repo, "evil.js", PAYLOAD + "\n")
        return repo

    def manifest(self, repo: Path) -> Path:
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "package.json", '{\n  "description": "MALICIOUS-DEP",\n  "dependencies": {\n    "evil-pkg": "1.0.0",\n'
                                         '    "ok": "1.0.0"\n  }\n}\n')
        self.commit(repo, "init")
        return repo

    def hard_linked(self, repo: Path) -> Path:
        self.clean(repo)
        self.write(repo, "hard.js", PAYLOAD + "\n")
        os.link(repo / "hard.js", repo / "hard2.js")
        return repo

    def locked(self, repo: Path) -> Path:
        self.clean(repo)
        self.write(repo, "locked/evil.js", PAYLOAD + "\n")
        os.chmod(repo / "locked", 0o555)
        self.addCleanup(os.chmod, repo / "locked", 0o755)
        return repo

    def undecodable(self, repo: Path) -> Path:
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "src/evil.js", PAYLOAD + "\n")
        self.commit(repo, "init")
        self.write(repo, UNDECODABLE, CLEAN + PAYLOAD + "\n")
        self.git(repo, "add", "--", UNDECODABLE)
        self.write(repo, UNDECODABLE, CLEAN)
        self.write(repo, UNDECODABLE_WORK, "mine\n")
        return repo

    def broken(self, repo: Path) -> Path:
        self.infected(repo)
        self.write(repo, "odd.txt", "BROKEN\n")
        return repo

    def test_each_checkout_is_cleared_as_main_clears_it(self):
        settings = {"stripped": [".git/config"], "absent": ["gone.cfg"], "unread": ["odd.cfg"],
                    "left_reasons": ["a hook in .githooks/x is left"], "left_paths": [".githooks/x"]}
        cases = [
            ("clean", self.clean, {}),
            ("clean, the base confirmed", self.clean, {"base_confirmed": True}),
            ("infected", self.infected, {"keep": ["vendor"], "copies": [["kept/a.js"], ["kept/b.js"]]}),
            ("infected, lockfiles kept, a package chosen", self.infected, {"remove_lockfiles": False, "choose": ["evil-pkg"]}),
            ("infected, settings taken", self.infected, {"settings": settings}),
            ("infected, a confirmed hook left", self.infected, {"settings": {**settings, "confirmed_hook_left": True}}),
            ("staged and committed payloads", self.staged, {}),
            ("staged, a confirmed hook left", self.staged, {"settings": {"confirmed_hook_left": True}}),
            ("a file the scan could not read", self.broken, {}),
            ("no commit to branch from", self.unborn, {}),
            ("a small read limit", self.infected, {"max_file_bytes": 10}),
            ("a chosen package dropped from its manifest", self.manifest, {"choose": ["evil-pkg"]}),
            ("an installed folder read once the tree is gone", self.infected, {"keep": ["node_modules/pkg"]}),
            ("hard-linked payloads", self.hard_linked, {}),
            ("a payload in a folder that cannot be written", self.locked, {}),
            ("names that are not UTF-8", self.undecodable, {}),
        ]
        for number, (name, build, case) in enumerate(cases):
            with self.subTest(name):
                mains, rusts = self.both(build, case, number)
                self.assertEqual(rusts, mains)


class _Verdict:
    """A verdict the script names, as main's remediator reads one."""

    def __init__(self, spec: dict):
        self.grade = Grade(spec["grade"])
        self.checkout = Checkout.CLEAN if not spec["acted"] else next(c for c in Checkout if c is not Checkout.CLEAN)
        self.base_fix = types.SimpleNamespace(branch="")
        self.text = spec["text"]


class _Lines:
    enabled = False

    def __init__(self):
        self.lines = []

    def line(self, text):
        self.lines.append(text)


class _Events:
    def __init__(self, lines):
        self.lines = lines

    def target(self, label, index, of):
        self.lines.append(f"target {label} {index}/{of}")

    def start(self, steps):
        self.lines.append(f"start {steps}")


def _answered(services: dict, kind: str, key: str):
    spec = services[kind].get(key)
    if isinstance(spec, str):
        raise RuntimeError(spec)
    return None if spec is None else _Verdict(spec)


def _said(services: dict, kind: str, repo) -> str:
    said = services[kind].get(str(repo), "")
    if said.startswith("raise:"):
        raise RuntimeError(said[len("raise:"):])
    return said


def main_remediator(case: dict) -> dict:
    """Run main's local fix or discard over the scripted services, in the form the probe writes."""
    services, prog = case["services"], _Lines()
    events = _Events(prog.lines)
    refusals = services.get("act_refusal", {})
    patches = [
        mock.patch.dict(os.environ, {"HOME": services["home"]}),
        mock.patch.object(remediator, "_local_repos", lambda cfg, opts, paths, sweep=True: [
            Path(r) for p in remediator._local_patterns(cfg, paths, sweep=sweep) for r in services["repos"].get(p, [])]),
        mock.patch.object(remediator, "bare_run_targets", lambda _cfg: list(services["bare"])),
        mock.patch.object(remediator, "_enclosing_repo_root", lambda *_: Path(services["enclosing"])),
        mock.patch.object(remediator, "no_repository_in", lambda patterns, **_: f"no repository in {', '.join(patterns)}"),
        mock.patch.object(remediator.auth, "resolve_token", lambda: (services.get("token"), services.get("source"))),
        mock.patch.object(remediator, "_preflight", lambda token, intent=None: services.get("preflight")),
        mock.patch.object(remediator.gitutil, "origin_slug", lambda repo: str(repo)),
        mock.patch.object(remediator.auth, "act_token", lambda token, source, slug: (None, refusals[slug]) if slug in refusals
                          else (token, None)),
        mock.patch.object(remediator.gitutil, "ref_exists", lambda repo, name: name in services["refs"]),
        mock.patch.object(remediator.prompt, "attended", lambda: services["attended"]),
        mock.patch.object(remediator, "FixVerdict", _Verdict),
        mock.patch.object(remediator, "render_fix_verdict", lambda v, attended: f"{v.text} (attended)" if attended else v.text),
        mock.patch.object(remediator, "current", lambda: events),
        mock.patch.object(remediator.pr_submit, "prepare_fix", lambda repo, *_a, base=None, **_k: _answered(
            services, "prepared", f"{repo}@{base or ''}")),
        mock.patch.object(remediator.pr_submit, "submit_fix_pr", lambda repo, _o, _s, _al, tok, base=None, **_k: _answered(
            services, "submitted", f"{repo}@{base or ''}@{tok or ''}")),
        mock.patch.object(remediator.pr_submit, "discard_branch", lambda repo: _said(services, "branch_discards", repo)),
        mock.patch.object(remediator.pr_submit, "discard_pr", lambda repo, tok: f"{_said(services, 'pr_discards', repo)} with {tok or 'none'}"),
    ]
    for patch in patches:
        patch.start()
    try:
        cfg, paths = {}, case.get("paths") or None
        if case["op"] == "fix_local":
            done = remediator._fix_local(cfg, None, {}, [], paths, prog, publish=case.get("publish", False), jobs=case.get("workers", 1),
                                         branches=case.get("branches") or None, resolver=object() if case.get("resolver") else None)
            answer = {"outcomes": [[o.summary, o.needs_review, o.acted, o.repository, remediator.fix_tag(o)] for o in done],
                      "tally": remediator.fix_tally(done),
                      "status": {remediator.exitcodes.CLEAN: "Clean", remediator.exitcodes.FINDINGS: "Findings"}.get(
                          remediator.fix_status(done), "Incomplete")}
        else:
            answer = {"outcomes": remediator._discard_local(cfg, None, case.get("branch", False), case.get("pr", False), paths, prog)}
    finally:
        for patch in reversed(patches):
            patch.stop()
    answer["lines"] = prog.lines
    return answer


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class RemediatorMatchesMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-act", "remediation_live_probe")

    def services(self, **changed) -> dict:
        home = str(self.root / "home")
        one, two = f"{home}/code/one", f"{home}/code/two"
        os.makedirs(one, exist_ok=True)
        os.makedirs(two, exist_ok=True)
        base = {"home": home, "bare": ["~/code/*"], "enclosing": one, "repos": {"~/code/*": [one, two], one: [one], "~/code/one": [one]},
                "token": "tok", "source": "env", "preflight": None, "act_refusal": {}, "refs": ["refs/heads/dev", "origin/rel", "refs/remotes/origin/rel"],
                "attended": False,
                "prepared": {f"{one}@": {"grade": "done", "acted": True, "text": f"{home}/code/one: cleaned"},
                             f"{two}@": {"grade": "history-remains", "acted": True, "text": "two: history"},
                             f"{one}@dev": {"grade": "done", "acted": False, "text": "one@dev: clean"},
                             f"{one}@rel": "it broke"},
                "submitted": {f"{one}@@tok": {"grade": "needs-review", "acted": False, "text": "one: review"},
                              f"{two}@@tok": None},
                "branch_discards": {one: "branch gone", two: "raise:no remote"},
                "pr_discards": {one: "PR closed", two: "PR closed"}}
        return {**base, **changed}

    def test_each_local_fix_and_discard_runs_as_mains(self):
        one = str(self.root / "home" / "code" / "one")
        cases = [
            {"op": "fix_local"},
            {"op": "fix_local", "workers": 4},
            {"op": "fix_local", "paths": [one], "resolver": True, "attended": True},
            {"op": "fix_local", "paths": [one], "branches": ["dev", "rel", "nope"]},
            {"op": "fix_local", "paths": ["~/code/one", str(self.root / "absent"), "x*"]},
            {"op": "fix_local", "paths": [str(self.root)]},
            {"op": "fix_local", "publish": True},
            {"op": "fix_local", "publish": True, "act_refusal": {one: "no credential reaches it"}},
            {"op": "fix_local", "publish": True, "preflight": "the token may not open a PR"},
            {"op": "fix_local", "branches": ["nope"], "paths": [one]},
            {"op": "discard_local", "branch": True},
            {"op": "discard_local", "pr": True},
            {"op": "discard_local", "branch": True, "pr": True, "preflight": "the token may not close a PR"},
            {"op": "discard_local", "pr": True, "preflight": "the token may not close a PR"},
            {"op": "discard_local", "branch": True, "pr": True, "act_refusal": {one: "no credential"}},
            {"op": "discard_local", "branch": True, "paths": [str(self.root / "absent")]},
            {"op": "discard_local", "branch": True, "paths": [str(self.root)]},
        ]
        for case in cases:
            changed = {key: case.pop(key) for key in ("attended", "act_refusal", "preflight") if key in case}
            request = {**case, "services": self.services(**changed)}
            with self.subTest(case=case, changed=changed):
                self.assertEqual(self.ask(request), main_remediator(request))

    def ask(self, request: dict) -> dict:
        done = subprocess.run([str(self.probe)], input=json.dumps(request), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)


if __name__ == "__main__":
    unittest.main()
