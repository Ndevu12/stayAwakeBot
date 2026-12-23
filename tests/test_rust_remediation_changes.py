"""The Rust remediation changes and write-back plan, strip and apply as main does: the same changes
on the same findings, and the same files left in the same working copies."""
import os
import random
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security.remediation import changes, classify, gates, oracle, writeback
from stayawake.bots.security.signatures import load_signatures
from tests.support.rust_probe import ProbeCase

SIGNATURES = [s for group in load_signatures().values() for s in group]
CONTENT_SIG = gates.codeloader_content_sig(SIGNATURES)
_RANDOM = random.Random(7)
_BLOB = "".join(_RANDOM.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(220))
PAYLOAD = "{}bal['!']='".format("glo") + _BLOB + "';"
SEAMED = "export default config;" + " " * 20 + PAYLOAD
SHIM = "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n\n"
CLEAN = "const config = {a: 1};\nexport default config;\n"
MARKERS = "node_modules\nconfig.bat\n/.gitignore\ntemp_auto_push.bat\n"
SETTINGS = ('{\n  // editor\n  "editor.tabSize": 2,\n  "task.allowAutomaticTasks": "on",\n  "tasks": [{"label": "x", "command": "node a.js"}],\n'
            '  "terminal.integrated.hideOnStartup": "always",\n  "debug.openDebug": "neverOpen",\n  "files.eol": "\\n",\n}\n')
ESCAPED_KEY = '{\n  "a": "\u00e9",\n  "task\\u002eallowAutomaticTasks": "on",\n  "s": "\\ud800",\n  "n": [1, 2.5, {"m": null}]\n}\n'


RAW_NAME = os.fsdecode(b"pay\xff.js")


def _exact(path: str) -> str:
    """A path as one character per byte of its name, the form the probe reads and writes."""
    return os.fsencode(path).decode("latin-1")


def _exact_changes(done) -> list:
    return [[c.action, _exact(c.path), c.detail] for c in done]


def _marked(content, path, payload, allowlist, opts, is_symlink=False):
    """The probe's judge: confirms content holding EVIL and fails to scan content holding BROKEN."""
    if b"BROKEN" in content:
        return oracle.SCAN_ERROR
    return ("evil-link" if is_symlink else "evil") if b"EVIL" in content else None


def _working_copy(base: Path) -> Path:
    """A working copy holding one target for each branch of applying a change, beside a folder outside it."""
    (base / "outside").mkdir(parents=True)
    (base / "outside" / "EVIL-out").write_text("EVIL\n")
    root = base / "repo"
    files = {
        "evil.js": "EVIL\n", "clean.js": "clean\n", "broken.txt": "BROKEN\n", "dir/a.txt": "EVIL\n", "dir/sub/b.txt": "kept\n",
        "target.js": "EVIL\n", "hard.js": "EVIL\n", ".gitignore": MARKERS, "keep/.gitignore": "keep\n",
        ".vscode/settings.json": SETTINGS, "evil/.vscode/settings.json": SETTINGS.replace("// editor", "// EVIL"),
        "hard/.vscode/settings.json": SETTINGS, "escaped/settings.json": ESCAPED_KEY,
    }
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    (root / RAW_NAME).write_text("EVIL\n")
    (root / "pay\ufffd.js").write_text("kept\n")
    (root / "raw").mkdir()
    (root / "raw" / "settings.json").write_bytes(b'{"a": "x\xff\xfe", "task\\u002eallowAutomaticTasks": "on"}\n')
    (root / "raw" / "edit.json").write_bytes(b'{"a": "x\xff", "task.allowAutomaticTasks": "on", "b": 1}\n')
    os.symlink("target.js", root / "link_in")
    os.symlink("../outside/EVIL-out", root / "link_out")
    os.symlink("dir/a.txt", root / "dir/link")
    os.link(root / "hard.js", root / "hard2.js")
    os.link(root / "hard/.vscode/settings.json", root / "hard/linked.json")
    os.symlink("../.vscode/settings.json", root / "keep/settings.json")
    return root


EVERY_CHANGE = [
    ["remove", "evil.js", "a"], ["remove", "clean.js", "b"], ["remove", "broken.txt", "c"], ["remove", "dir", "d"], ["remove", "gone.js", "e"],
    ["remove", "link_in", "f"], ["remove", "link_out", "g"], ["remove", "hard.js", "h"], ["remove", ".", "i"], ["remove", "../outside/EVIL-out", "j"],
    ["strip-gitignore", ".gitignore", "k"], ["strip-gitignore", "keep/.gitignore", "l"], ["strip-gitignore", "gone/.gitignore", "m"],
    ["strip-settings", ".vscode/settings.json", "n"], ["strip-settings", "evil/.vscode/settings.json", "o"],
    ["strip-settings", "hard/.vscode/settings.json", "p"], ["strip-settings", "escaped/settings.json", "q"], ["strip-settings", "raw/settings.json", "r"],
    ["strip-settings", "raw/edit.json", "s"], ["strip-settings", "keep/settings.json", "t"], ["strip-settings", "dir/sub", "u"], ["remove", RAW_NAME, "v"],
]


def _snapshot(base: Path) -> dict:
    """Every entry under a folder: a link's target, a folder, or a file's bytes and permissions."""
    found = {}
    for folder, names, files in os.walk(base):
        for name in names + files:
            path = Path(folder) / name
            relative = path.relative_to(base).as_posix()
            if path.is_symlink():
                found[relative] = ["link", os.readlink(path)]
            elif path.is_dir():
                found[relative] = ["dir"]
            else:
                found[relative] = ["file", path.read_bytes().decode("latin-1"), oct(path.stat().st_mode & 0o777)]
    return found


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class RemediationChangesAsMainDoes(ProbeCase):
    package = "saw-act"
    example = "remediation_changes_probe"
    maxDiff = None

    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.room = Path(os.path.realpath(made.name))
        (self.room / "home").mkdir()
        isolated = {name: value for name, value in os.environ.items() if not name.startswith(("GIT_", "SAW_", "XDG_"))}
        patched = mock.patch.dict(os.environ, {**isolated, "HOME": str(self.room / "home")}, clear=True)
        patched.start()
        self.addCleanup(patched.stop)
        self.cases = 0

    def ask(self, request: dict) -> dict:
        return self.probe([request])[0]

    def both(self, build, mains, request: dict):
        """Run main and the Rust on two equal copies. Returns each answer and each copy's entries."""
        self.cases += 1
        main_base, rust_base = self.room / f"main{self.cases}", self.room / f"rust{self.cases}"
        main_root, rust_root = build(main_base), build(rust_base)
        main_answer = mains(main_root)
        rust_answer = self.ask({**request, "repo": str(rust_root)})
        return (main_answer, _snapshot(main_base)), (rust_answer, _snapshot(rust_base))

    def test_each_finding_is_planned_as_mains(self):
        long = "Ünïcode description that runs well past the sixty characters kept in a change note"
        asked = [
            {"path": "a.js", "remediation": "remove-file", "confidence": "confirmed", "description": long},
            {"path": "a.js", "remediation": "remove-file", "confidence": "confirmed", "description": "again"},
            {"path": "b.js", "remediation": "remove-file", "confidence": "heuristic", "description": "d"},
            {"path": "c.js", "remediation": "manual", "confidence": "confirmed", "description": "d"},
            {"path": ".vscode/tasks.json", "remediation": "remove-foreign-vscode", "confidence": "confirmed", "description": "d"},
            {"path": ".vscode/settings.json", "remediation": "remove-foreign-vscode", "confidence": "confirmed", "description": "d"},
            {"path": ".vscode/other.json", "remediation": "remove-foreign-vscode", "confidence": "confirmed", "description": "d"},
            {"path": ".gitignore", "remediation": "strip-gitignore-markers", "confidence": "confirmed", "description": "markers"},
            {"path": ".gitignore", "remediation": "remove-file", "confidence": "confirmed", "description": "whole"},
            {"path": "x.sh", "remediation": "remove-git-exec-payload", "confidence": "confirmed", "description": "d"},
            {"path": RAW_NAME, "remediation": "remove-file", "confidence": "confirmed", "description": "raw name"},
        ] + [{"path": path, "remediation": "remove-file", "confidence": "confirmed", "description": "d"}
             for path in ("", ".", "./", "./.", "..", "../", "./..", "../x", "a/..")]
        findings = [SimpleNamespace(**finding) for finding in asked]
        as_list = lambda change: None if change is None else [change.action, _exact(change.path), change.detail]
        mains = {"auto": [changes.is_auto_fixable(f) for f in findings], "repairs": [as_list(changes.repair_for(f)) for f in findings],
                 "plan": [as_list(c) for c in changes.plan(findings)]}
        self.assertEqual(self.ask({"ask": "plan", "findings": [{**finding, "path": _exact(finding["path"])} for finding in asked]}), mains)

    def test_each_text_is_stripped_as_mains(self):
        works = [
            SETTINGS, ESCAPED_KEY, "", "{", "{}", '{"editor.tabSize": 2}\n', '{"terminal.integrated.hideOnStartup": "always"}\n',
            '{"nested": {"tasks": [1], "task.allowAutomaticTasks": "on"}}\n', '{"a": 1, /* c */ "task.allowAutomaticTasks": "on"}\n',
            '{"task.allowAutomaticTasks": "on" /* c */, "b": 2}\n', '{"task.allowAutomaticTasks": "on", // c\n "b": 2}\n',
            '{"tasks": [1, {"x": "]"}], "b": 2, "tasks": {"y": 1},}\n', '{"tasks": [1, 2\n', '{"a": 1, "a": 2, "task\\u002eallowAutomaticTasks": "on"}\n',
            '{"task\\u002eallowAutomaticTasks": "on", "n": NaN}\n', '{"task\\u002eallowAutomaticTasks": "on", "n": 1e999}\n',
            '{"task.allowAutomaticTasks": "on", "task.allowAutomaticTasks": "off", "b": [true]}\n', '["task.allowAutomaticTasks"]\n',
            '\ufeff{"task\\u002eallowAutomaticTasks": "on", "é": "\\u00e9\\ud83d\\ude00"}\n', '{"tasks": 1, "b": 2}\n',
            MARKERS, "CONFIG.BAT\r\nkeep\n", "keep\n", "# environ\n\n\nnode_modules\n",
        ]
        settings_repair, gitignore_repair = changes.text_repair("strip-settings"), changes.text_repair("strip-gitignore")
        for work in works:
            repaired = settings_repair(work)
            mains = {"settings": changes.strip_settings_autorun(work), "gitignore": changes.strip_gitignore_text(work),
                     "settings_repair": repaired, "gitignore_repair": gitignore_repair(work),
                     "proves": settings_repair.proves(work, repaired or work), "remove_has_repair": changes.text_repair("remove") is not None}
            with self.subTest(work=work[:60]):
                self.assertEqual(self.ask({"ask": "texts", "work": work}), mains)

    def test_each_change_is_applied_as_mains(self):
        def occupied(base):
            root = _working_copy(base)
            (root / ".saw" / "rollback").mkdir(parents=True)
            (root / ".saw" / "rollback" / "evil.js").write_text("older\n")
            os.symlink("../../outside", root / ".saw" / "rollback" / "dir")
            return root
        for build, rollback, condemned in ((_working_copy, True, True), (_working_copy, False, False), (occupied, True, False)):
            def mains(root):
                skipped = []
                cond = oracle.still_condemned(root, {}, [], None) if condemned else None
                applied = changes.apply(root, [changes.Change(*c) for c in EVERY_CHANGE], changes.rollback_path(root) if rollback else None,
                                        condemned=cond, on_skip=lambda path, reason: skipped.append([_exact(path), reason]))
                return {"applied": _exact_changes(applied), "skipped": skipped}
            with self.subTest(rollback=rollback, condemned=condemned, build=build.__name__), mock.patch.object(oracle, "content_confirms", _marked):
                mine, rusts = self.both(build, mains, {"ask": "apply", "changes": [[a, _exact(p), d] for a, p, d in EVERY_CHANGE], "rollback": rollback, "condemned": condemned})
                led_to = [change for change in rusts[0]["applied"] if change[2] == "a removed link led to it"]
                self.assertEqual([path for _, path, _ in led_to], ["target.js"] if condemned else [])
                rusts[0]["applied"] = [change for change in rusts[0]["applied"] if change not in led_to]
                self.assertEqual(rusts, mine)

    def test_the_rollback_store_is_ignored_and_paths_removed_as_mains(self):
        def with_ignore(text):
            def build(base):
                root = _working_copy(base)
                if text is None:
                    (root / ".gitignore").unlink()
                elif text == "link":
                    (root / ".gitignore").unlink()
                    os.symlink("keep/.gitignore", root / ".gitignore")
                else:
                    (root / ".gitignore").write_bytes(text.encode("utf-8"))
                return root
            return build
        for text in (None, "link", "", "\n\n", "node_modules", "a\r\nb\r\n", ".saw/\n", "  .saw/  \n", changes._ROLLBACK_COMMENT + "\n", "x\x0by\n"):
            with self.subTest(ignore=text):
                mine, rusts = self.both(with_ignore(text), changes.ensure_ignored, {"ask": "ensure_ignored"})
                self.assertEqual(rusts, mine)
        paths = ["evil.js", "dir", "gone.js", "link_out", "link_in", "../outside/EVIL-out", ".", "evil.js", "dir/sub/b.txt", RAW_NAME]
        as_lists = _exact_changes
        mine, rusts = self.both(_working_copy, lambda root: as_lists(changes.remove_paths(root, paths, changes.rollback_path(root), "gone")),
                                {"ask": "remove_paths", "paths": [_exact(path) for path in paths]})
        self.assertEqual(rusts, mine)
        findings = [SimpleNamespace(path=path) for path in paths]
        mine, rusts = self.both(_working_copy, lambda root: as_lists(changes.remove_residual(root, findings, changes.rollback_path(root))),
                                {"ask": "remove_residual", "paths": [_exact(path) for path in paths]})
        self.assertEqual(rusts, mine)

    def test_each_recovery_is_written_back_as_mains(self):
        excised = gates._seam_strip(SHIM + SEAMED + "\n", ".js", CONTENT_SIG)
        crlf_excised = gates._seam_strip("x" + " " * 20 + PAYLOAD + "\n", ".js", CONTENT_SIG)
        cases = [
            ("recovery", False, "", CLEAN + PAYLOAD + "\n", CLEAN), ("recovery", False, "", CLEAN + PAYLOAD + "\n", "other\n"),
            ("recovery", False, "", CLEAN + PAYLOAD + "\n", ""), ("recovery", False, "", CLEAN + PAYLOAD + "\n", PAYLOAD + "\n"),
            ("recovery", True, "", SHIM + SEAMED + "\n", excised), ("recovery", True, "", SHIM + SEAMED + "\n", CLEAN),
            ("suggested", False, "restore", CLEAN + PAYLOAD + "\n", CLEAN), ("suggested", False, "seam", SHIM + SEAMED + "\n", excised),
            ("suggested", False, "seam", "x" + " " * 20 + PAYLOAD + "\r\n", crlf_excised), ("suggested", False, "seam", None, excised),
            ("suggested", False, "seam", "hard", excised), ("suggested", False, "restore", "link", CLEAN),
        ]
        raw_name = os.fsdecode(b"sub/r\xff.js")
        cases = [(*case, "sub/a.js") for case in cases] + [
            ("recovery", False, "", CLEAN + PAYLOAD + "\n", CLEAN, raw_name), ("recovery", True, "", SHIM + SEAMED + "\n", excised, raw_name),
            ("suggested", False, "seam", SHIM + SEAMED + "\n", excised, raw_name), ("suggested", False, "restore", CLEAN + PAYLOAD + "\n", CLEAN, raw_name),
        ]
        for kind, is_excised, mode, work, clean, path in cases:
            def build(base, work=work, path=path):
                root = base / "repo"
                (root / "sub").mkdir(parents=True)
                if work == "hard":
                    (root / path).write_text(SHIM + SEAMED + "\n")
                    os.link(root / path, root / "b.js")
                elif work == "link":
                    (root / "c.js").write_text(CLEAN + PAYLOAD + "\n")
                    os.symlink("../c.js", root / path)
                elif work is not None:
                    (root / path).write_bytes(work.encode("utf-8"))
                return root
            def mains(root):
                if kind == "recovery":
                    found = classify.Recovery(path=path, clean_rev="c", label="l", diff="", clean_text=clean, excised=is_excised)
                    return writeback.apply_recovery(str(root), found, changes.rollback_path(root), CONTENT_SIG)
                found = classify.Suggested(path=path, signature_id="s", reason="r", action="a", diff="", excised_text=clean, line=None,
                                           apply_mode=mode)
                return writeback.apply_suggested(str(root), found, changes.rollback_path(root), CONTENT_SIG)
            with self.subTest(kind=kind, mode=mode, path=_exact(path), work=(work or "")[:30], clean=(clean or "")[:30]):
                mine, rusts = self.both(build, mains, {"ask": "write_back", "kind": kind, "excised": is_excised, "apply_mode": mode,
                                                       "path": _exact(path), "clean": clean})
                self.assertEqual(rusts, mine)


if __name__ == "__main__":
    unittest.main()
