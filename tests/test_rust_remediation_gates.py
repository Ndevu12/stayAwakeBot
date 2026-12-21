"""The Rust remediation gates, classifier, footprint strippers and oracle give main's answers to the
same questions on the same texts, findings and repositories."""
import dataclasses
import json
import os
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security.remediation import classify, footprint, gates, oracle
from stayawake.bots.security.signatures import load_signatures
from tests.support.rust_probe import ProbeCase

SIGNATURES = [s for group in load_signatures().values() for s in group]
CONTENT_SIG = gates.codeloader_content_sig(SIGNATURES)
_RANDOM = random.Random(7)
_BLOB = "".join(_RANDOM.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(220))
BANG = "{}bal['!']=".format("glo")
CHAR_CODE = "String.{}CharCode(127)\n".format("from")
PAYLOAD = BANG + "'" + _BLOB + "';"
SEAMED = "export default config;" + " " * 20 + PAYLOAD
SHIM = "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n\n"
CLEAN = "const config = {a: 1};\nexport default config;\n"
RAW_NAME = os.fsdecode(b"r\xff.js")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e", "-c", "commit.gpgsign=false", *args], cwd=repo, check=True,
                   capture_output=True)


def _repo(room: Path, name: str, history: list[str], work: str | None, file: str = "a.js") -> Path:
    repo = room / name
    repo.mkdir()
    _git(repo, "init", "-q")
    for version in history:
        (repo / file).write_text(version, encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", f"version {len(version)}")
    if work is not None:
        (repo / file).write_text(work, encoding="utf-8")
    return repo


def _marked(content, path, payload, allowlist, opts, is_symlink=False):
    """The probe's judge: confirms content holding EVIL and fails to scan content holding BROKEN."""
    if b"BROKEN" in content:
        return oracle.SCAN_ERROR
    return ("evil-link" if is_symlink else "evil") if b"EVIL" in content else None


@unittest.skipUnless(shutil.which("cargo") and shutil.which("git") and os.name == "posix", "cargo or git is not installed")
class RemediationAnswersAsMainDoes(ProbeCase):
    package = "saw-act"
    example = "remediation_gates_probe"
    maxDiff = None

    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.room = Path(os.path.realpath(made.name))
        for name in ("home", "box"):
            (self.room / name).mkdir()
        isolated = {name: value for name, value in os.environ.items() if not name.startswith(("GIT_", "SAW_", "XDG_"))}
        patched = mock.patch.dict(os.environ, {**isolated, "HOME": str(self.room / "home"), "GIT_CONFIG_NOSYSTEM": "1"}, clear=True)
        patched.start()
        self.addCleanup(patched.stop)

    def ask(self, request: dict) -> dict:
        return self.probe([{**request, "room": str(self.room / "probe")}])[0]

    def test_each_gate_answers_as_mains(self):
        cases = [
            ("", ""), (PAYLOAD, ""), (CLEAN + PAYLOAD + "\n", CLEAN), (CLEAN + "module.exports=runServer;" + PAYLOAD + "\n", CLEAN),
            (SEAMED + "\n", "export default config;\n"), (SHIM + SEAMED + "\n", "export default config;\n"),
            (SHIM + "const fs = require('fs');\n" + SEAMED + "\n", CLEAN), ("eval(atob('aGk='))" + " " * 20 + PAYLOAD + "\n", CLEAN),
            ("x" + " " * 20 + PAYLOAD + "\r\n", "x\r\n"), (CHAR_CODE, ""), ("--- a\n+++ b\n" + PAYLOAD + "\n", "--- a\n+++ b\n"),
            ("a ​ 　\x0bb  \t", "a"), ("lone " * 30, "lone"), (CLEAN * 120 + PAYLOAD + "\n", CLEAN * 120),
            ("const pkg = 'abcdefghij';" + " " * 16 + _BLOB + "\n", ""),
            ("a['constructor']('return 1')();\n" + SEAMED + "\n", CLEAN),
        ]
        for work, clean in cases:
            line = work.splitlines()[0] if work.splitlines() else ""
            mains = {
                "carries": gates._carries_payload(work, CONTENT_SIG), "packed": gates._is_packed_line(work),
                "pure": gates._line_is_pure_payload(work, CONTENT_SIG), "first_line_pure": gates._line_is_pure_payload(line, CONTENT_SIG),
                "seam": gates._seam_strip(work, ".js", CONTENT_SIG), "has_seam": gates.has_concealment_seam(work, "src/a.config.mjs", CONTENT_SIG),
                "safe": gates._safe_to_recover(work, clean, CONTENT_SIG), "diff": gates._recovery_diff(work, clean, CONTENT_SIG),
                "subsequence": gates._is_subsequence(clean, work), "concealment": [gates._is_concealment(ch) for ch in work],
            }
            with self.subTest(work=work[:60]):
                self.assertEqual(self.ask({"ask": "gates", "work": work, "clean": clean, "path": "src/a.config.mjs"}), mains)

    def classify_both(self, repo: Path, path: str = "a.js", merge_clean: str | None = None) -> dict:
        finding = SimpleNamespace(path=path, signature_id="loader-global-bang", line=3)
        found = classify.classify_recovery(str(repo), finding, CONTENT_SIG, merge_clean)
        mains = {"kind": type(found).__name__, **dataclasses.asdict(found)}
        if mains["kind"] == "Recovery":
            mains.pop("excised"), mains.update(excised=found.excised)
        mains.update({field: json.dumps(mains[field]) for field in ("path", "action") if field in mains})
        rusts = self.ask({"ask": "classify", "repo": str(repo), "path": os.fsencode(path).decode("latin-1"), "signature_id": "loader-global-bang", "line": 3,
                          "merge_clean": merge_clean})
        self.assertEqual(rusts, mains)
        return mains

    def test_each_remedy_is_chosen_as_mains(self):
        box = self.room / "box"
        plain = box / "plain"
        plain.mkdir()
        (plain / "a.js").write_text(SEAMED + "\n", encoding="utf-8")
        (plain / "b.js").write_text(CHAR_CODE, encoding="utf-8")
        untracked = _repo(box, "untracked", ["x\n"], None, "b.js")
        (untracked / "a.js").write_text("plain\n", encoding="utf-8")
        broken = _repo(box, "broken", [CLEAN], CLEAN + PAYLOAD + "\n")
        blob = subprocess.run(["git", "rev-parse", "HEAD:a.js"], cwd=broken, capture_output=True, text=True, check=True).stdout.strip()
        (broken / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        rawbroken = _repo(box, "rawbroken", [CLEAN], CLEAN + PAYLOAD + "\n", RAW_NAME)
        blob = subprocess.run(["git", "rev-parse", "HEAD:" + RAW_NAME], cwd=rawbroken, capture_output=True, text=True, check=True).stdout.strip()
        (rawbroken / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        expected = [
            (plain, "a.js", None, "Suggested", "no-vcs"), (plain, "b.js", None, "Manual", "no-vcs"), (plain, "gone.js", None, "Manual", "no-vcs"),
            (untracked, "a.js", None, "Manual", "untracked"),
            (_repo(box, "append", [CLEAN], CLEAN + PAYLOAD + "\n"), "a.js", None, "Recovery", None),
            (_repo(box, "excise", ["export default config;\n"], SHIM + SEAMED + "\n"), "a.js", None, "Recovery", None),
            (_repo(box, "edited", [CLEAN], "// edited\n" + SEAMED + "\n"), "a.js", None, "Suggested", "legit-changes"),
            (_repo(box, "mixed", [CLEAN], CLEAN + "run();" + PAYLOAD + "\n"), "a.js", None, "Manual", "legit-changes"),
            (_repo(box, "born", [PAYLOAD + "\n"], PAYLOAD + "\neval(atob('aGk='))\n"), "a.js", None, "Manual", "born-infected"),
            (_repo(box, "seamborn", [SEAMED + "\n"], None), "a.js", None, "Suggested", "born-infected"),
            (_repo(box, "literal", [CHAR_CODE], None), "a.js", None, "Manual", "intrinsic-match"),
            (_repo(box, "merged", [PAYLOAD + "\n"], CLEAN + PAYLOAD + "\n"), "a.js", CLEAN, "Suggested", "merge-clean-recovered"),
            (_repo(box, "unmerged", [PAYLOAD + "\n"], CLEAN + PAYLOAD + "\n"), "a.js", BANG + "1\n", "Manual", None),
            (broken, "a.js", None, "Manual", "inspect-failed"),
            (_repo(box, "rawliteral", ["String.fromCharCode(127)\n"], None, RAW_NAME), RAW_NAME, None, "Manual", "intrinsic-match"),
            (_repo(box, "rawmixed", [CLEAN], CLEAN + "run();" + PAYLOAD + "\n", RAW_NAME), RAW_NAME, None, "Manual", "legit-changes"),
            (_repo(box, "rawappend", [CLEAN], CLEAN + PAYLOAD + "\n", RAW_NAME), RAW_NAME, None, "Recovery", None),
            (rawbroken, RAW_NAME, None, "Manual", "inspect-failed"),
        ]
        for repo, path, merge_clean, kind, reason in expected:
            with self.subTest(repo=repo.name, path=path):
                mains = self.classify_both(repo, path, merge_clean)
                self.assertEqual(mains["kind"], kind)
                if reason is not None:
                    self.assertEqual(mains["reason"], reason)

    def test_each_footprint_is_stripped_as_mains(self):
        markers = "node_modules\nconfig.bat\n/.gitignore\ntemp_auto_push.bat\n"
        cases = [
            {"category": "code-loader", "path": "a.config.mjs", "work": SHIM + SEAMED + "\n"},
            {"category": "code-loader", "path": "a.js", "work": CLEAN},
            {"category": "git-marker", "path": ".gitignore", "work": markers},
            {"category": "git-marker", "path": "sub/.gitignore", "work": "CONFIG.BAT\r\nkeep\n"},
            {"category": "git-marker", "path": ".gitignore", "work": "keep\n"},
            {"category": "git-marker", "path": ".gitignore", "work": ""},
            {"category": "git-marker", "path": "notes.txt", "work": markers},
            {"category": "git-marker", "path": ".gitignore", "work": "# environ\n\n\nnode_modules\n"},
            {"category": "workflow", "path": "a.yml", "work": markers, "remediation": "remove-file"},
            {"category": "workflow", "path": "", "work": "", "remediation": "remove-file"},
        ]
        for case in cases:
            finding = SimpleNamespace(category=case["category"], path=case["path"], remediation=case.get("remediation", "manual"))
            carries = footprint.carries_footprint(finding, SIGNATURES)
            corrector = footprint.corrector_for(finding, SIGNATURES)
            mains = {"foreign": footprint.foreign_path(finding), "carries": None if carries is None else carries(case["work"]),
                     "corrected": None if corrector is None else corrector(case["work"]),
                     "beside": sorted(footprint.lines_beside_markers(case["path"]))}
            with self.subTest(case=case):
                rusts = self.ask({"ask": "footprint", **case})
                rusts["beside"] = sorted(rusts["beside"])
                self.assertEqual(rusts, mains)

    def test_the_oracle_judges_trees_and_files_as_mains(self):
        repo = _repo(self.room / "box", "judged", ["EVIL\n"], None, "a.txt")
        (repo / "b.txt").write_text("clean\n", encoding="utf-8")
        (repo / "c.txt").write_text("BROKEN\n", encoding="utf-8")
        (repo / "sub").mkdir()
        (repo / "sub" / "d.txt").write_text("EVIL again\n", encoding="utf-8")
        os.symlink("EVIL-target", repo / "link")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "more")
        (repo / "b.txt").write_text("EVIL now\n", encoding="utf-8")
        (repo / "a.txt").unlink()
        paths = ["a.txt", "b.txt", "c.txt", "sub", "sub/d.txt", "link", "missing", "b.txt/under"]
        with mock.patch.object(oracle, "content_confirms", _marked):
            survives = oracle.survives(str(repo), {}, [], None)
            condemned = oracle.still_condemned(repo, {}, [], None)
            mains = {"in_tree": [survives("HEAD", path) for path in paths], "on_disk": [condemned(path) for path in paths],
                     "unjudged": [oracle.could_not_judge(it) for it in ("read-error", "materialize-error", "scan-error", "evil")],
                     "none_unjudged": oracle.could_not_judge(None)}
        self.assertEqual(self.ask({"ask": "oracle", "repo": str(repo), "treeish": "HEAD", "paths": paths}), mains)
        rusts = self.ask({"ask": "oracle", "repo": str(repo), "treeish": "no-such-commit", "paths": ["a.txt"]})
        with mock.patch.object(oracle, "content_confirms", _marked):
            self.assertEqual(rusts["in_tree"], [oracle.survives(str(repo), {}, [], None)("no-such-commit", "a.txt")])


if __name__ == "__main__":
    unittest.main()
