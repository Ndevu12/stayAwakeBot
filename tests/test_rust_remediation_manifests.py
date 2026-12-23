"""saw-act rewrites manifests and removes installed trees as main's remediation does: the same answers,
the same planned text and the same tree left behind, for each branch of main's manifest and installed
logic."""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.models import Finding, Severity
from stayawake.bots.security.remediation import installed, manifest
from tests.support.rust_probe import ProbeCase

LOCK = b'{"lockfileVersion": 3}'
LEFT_BEHIND_A_LINK = "left for you to check, because it is reached through a link: "


def finding(path, state="malicious", name="evil", package="evil@1.0.0"):
    return Finding("dep", "supply-chain-dep", Severity.HIGH, path, "d", dependency_state=state, package=package,
                   package_name=name)


FINDINGS = [finding("package.json"), finding("a/package.json", package="evil@2.0.0"),
            finding("package.json", name="@scope/bad", package="@scope/bad@3.1.0"), finding("package.json", name="x", package="@x"),
            finding("package.json", name="y", package="y"), finding("package.json", state="vulnerable", name="ok"),
            finding("package.json", name=None), finding("package.json", name=""), finding("a/lock.json", name="z"),
            finding("b/package.json/", name="trail"), finding("package.json", name="\ud800", package="evil@1"),
            finding("odd\udcff/package.json", name="evil")]

MANIFEST = '{\n  "name": "app",\n  "dependencies": {\n    "left": "1",\n    "evil": "^1.0.0"\n  },\n  "devDependencies": {\n    "evil": "1",\n    "kept": "2"\n  }\n}\n'
TEXTS = {
    "both fields": MANIFEST, "crlf": MANIFEST.replace("\n", "\r\n"), "absent": '{"dependencies": {"a": "1"}}',
    "not a mapping": "[1]", "not json": "{ nope", "empty": "", "comments": '{\n  // c\n  "dependencies": {\n    "evil": "1"\n  }\n}',
    "one line": '{"dependencies": {"evil": "1", "a": "2"}}', "escaped quote": '{\n "dependencies": {\n  "evil": "1\\"x"\n }\n}',
    "not a version": '{\n "dependencies": {\n  "evil": {"v": 1}\n }\n}', "nan": '{\n "dependencies": {\n  "evil": "1"\n },\n "n": NaN\n}',
    "comma in a string": '{\n "s": "a,}",\n "dependencies": {\n  "evil": "1"\n }\n}', "byte order mark": "\ufeff" + MANIFEST,
    "escaped name": '{\n "dependencies": {\n  "\\u0065vil": "1"\n }\n}', "pattern name": '{\n "dependencies": {\n  "e.il": "1",\n  "x": "1"\n }\n}',
    "last only": '{\n "optionalDependencies": {\n  "a": "1",\n  "evil": "1"\n },\n "peerDependencies": {"evil": "1"}\n}',
    "line separator": '{\n "d": "\u2028",\n "dependencies": {\n  "evil": "1"\n }\n}', "tabs": '{\n\t"dependencies": {\n\t\t"evil"\t:\t"1" ,\n\t\t"a": "1"\n\t}\n}',
    "lone surrogate name": '{\n "dependencies": {\n  "\\ud800": "1",\n  "a": "1"\n }\n}', "duplicate field": '{\n "dependencies": {"a": "1"},\n "dependencies": {\n  "evil": "1"\n }\n}', "whole numbers": '{\n "v": 1.0,\n "dependencies": {\n  "evil": "1"\n }\n}',
}


def checkout(root: Path) -> None:
    """A checkout with manifests, installed trees, generated outputs and lockfiles."""
    files = {"package.json": MANIFEST, "a/package.json": MANIFEST, "a/b/package.json": '{"dependencies": {"left": "1"}}',
             "node_modules/evil/package.json": MANIFEST, ".git/package.json": MANIFEST, ".venv/package.json": MANIFEST,
             ".saw/rollback/package.json": MANIFEST, "bad/package.json": b"\xff\xfe", "big/package.json": " " * 2_000_001,
             "c/package.json": '{\n "dependencies": {\n  "@scope/bad": "1",\n  "evil": "1"\n }\n}',
             "pkg/node_modules/x/index.js": "x", ".pnp.cjs": "x", ".yarn/cache/z": "z", ".yarn/other": "o",
             "pkg/.pnp.data.json": "{}", "dist/app.js": "x", "dist/kept/k.js": "k", "build/b.js": "b", "out": "a file",
             "node_modules/keep-me/k.js": "k", "node_modules/.bin/tool": "t", "package-lock.json": LOCK, "a/yarn.lock": "",
             "proof/package-lock.json": LOCK, "proof/a/yarn.lock": "", "linked/target.txt": "t",
             "odd\udcff/package.json": MANIFEST, "p\udcfe/node_modules/x/i.js": "x", "dist/\udcff.js": "x",
             "s/package.json": '{\n "dependencies": {\n  "\\ud800": "1",\n  "evil": "1"\n }\n}'}
    for relative, content in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_bytes(content if isinstance(content, bytes) else content.encode())
    os.symlink(root / "a", root / "link-dir")
    os.symlink(root / "a/package.json", root / "d-package.json")
    (root / "e").mkdir()
    os.symlink(root / "a/package.json", root / "e/package.json")
    (root / "f").mkdir()
    os.link(root / "a/b/package.json", root / "f/package.json")
    os.symlink(root / "linked", root / ".next")
    os.symlink(root / "linked/target.txt", root / "bun.lock")


def tree(root: Path) -> dict:
    """Every path under a root, with what it holds."""
    found = {}
    for here, folders, names in os.walk(root):
        for name in folders + names:
            path = Path(here) / name
            found[str(path.relative_to(root))] = (f"link:{os.readlink(path)}".replace(str(root), "<root>") if path.is_symlink()
                                                  else "dir" if path.is_dir() else path.read_bytes().hex())
    return found


def _rel(paths, root: Path) -> list:
    return sorted(str(Path(p).relative_to(root)) if Path(p).is_relative_to(root) else str(p) for p in paths)


def main_answer(request: dict, root: Path):
    """Ask main's remediation the request the probe answers."""
    keep = request.get("keep", [])
    found = request.get("findings", [])
    at = lambda field: root / request[field]
    op = request["op"]
    if op == "drop_from_manifest":
        return manifest.drop_from_manifest(request["text"], set(request["names"]))
    if op == "declared_malicious":
        return {name: [list(v), list(p)] for name, (v, p) in manifest.declared_malicious(found).items()}
    if op == "dropping":
        return {path: sorted(names) for path, names in manifest.dropping(found, set(request["chosen"])).items()}
    if op == "manifests_cleared":
        return manifest.manifests_cleared(root, found, request["rewritten"])
    if op == "manifests":
        return _rel(manifest.manifests(root), root)
    if op == "proposed_text":
        return manifest.proposed_text(root, request["relative"], set(request["names"]))
    if op == "drop_dependencies":
        within = request.get("within")
        return manifest.drop_dependencies(root, set(request["names"]), {k: set(v) for k, v in within.items()} if within else within)
    if op == "kept_paths":
        return _rel(installed.kept_paths(root, keep), root)
    if op == "unmatched_keep":
        return installed.unmatched_keep(root, keep)
    if op in ("kept_by_operator", "holds_a_kept_path"):
        return getattr(installed, op)(at("path"), root, keep)
    if op == "build_output_dirs":
        return _rel(installed.build_output_dirs(root, keep=keep), root)
    if op == "derived_paths":
        unreadable = []
        return [_rel(installed.derived_paths(root, unreadable, keep), root), _rel(unreadable, root)]
    if op == "remove_confirmed":
        proof = root / request["lockfile_root"] if request.get("lockfile_root") else None
        done = installed.remove_confirmed(root, keep=keep, remove_lockfiles=request.get("remove_lockfiles", True), lockfile_root=proof)
        return {"removed_trees": done.removed_trees, "removed_builds": done.removed_builds,
                "removed_lockfiles": _rel(done.removed_lockfiles, root), "not_removed": _rel(done.not_removed, root),
                "unreadable": _rel(done.unreadable, root), "operator_kept": done.operator_kept,
                "keep_unmatched": done.keep_unmatched, "acted": done.acted, "note": done.note()}
    if op == "remove_generated":
        left = []
        confirms = request.get("confirms")
        reader = (lambda p: p in {root / c for c in confirms}) if confirms is not None else None
        gone = installed.remove_generated(at("tree"), root, request.get("tracked", ()), keep, reader, left)
        return [gone, _rel(left, root)]
    if op == "remove_lockfiles_of":
        return _rel(installed.remove_lockfiles_of(root, keep=keep), root)
    if op == "lockfiles_under":
        return _rel(installed.lockfiles_under(root), root)
    if op == "lockfile_stays":
        with mock.patch.dict(os.environ, request["env"], clear=True):
            return installed.lockfile_stays()
    raise ValueError(op)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class RemediationManifestsMatchMain(ProbeCase):
    package = "saw-act"
    example = "remediation_manifests_probe"

    def assert_same(self, request: dict, prepare=checkout, left_behind_a_link: str = "") -> None:
        """Ask both sides the request on their own copy of the checkout and compare answers and trees, the lockfile only
        the rebuild says it left behind a link checked and set aside."""
        sides = {}
        for side in ("main", "rust"):
            root = self.work / side
            root.mkdir()
            if prepare:
                prepare(root)
            asked = {**request, "root": str(root)}
            sent = {**asked, "findings": [{k: f.to_dict()[k] for k in ("path", "package_name", "package", "dependency_state")}
                                                for f in request.get("findings", [])]}
            answer = main_answer(asked, root) if side == "main" else self.probe([sent])[0]
            if side == "rust" and left_behind_a_link:
                self.assertTrue(answer["note"].endswith(f"{LEFT_BEHIND_A_LINK}{left_behind_a_link}"), answer["note"][-200:])
                answer["note"] = answer["note"].removesuffix(f"{LEFT_BEHIND_A_LINK}{left_behind_a_link}").removesuffix("; ").removesuffix(". ")
            sides[side] = (answer, tree(root))
            shutil.rmtree(root, ignore_errors=True)
        self.assertEqual(sides["main"], sides["rust"])

    def test_each_manifest_text_is_rewritten_as_main_rewrites_it(self):
        for name, text in TEXTS.items():
            for names in (["evil"], ["evil", "@scope/bad"], ["e.il"], [], ["\ud800"]):
                with self.subTest(name, names=names):
                    self.assert_same({"op": "drop_from_manifest", "text": text, "names": names}, None)

    def test_the_findings_name_the_same_packages_and_manifests(self):
        self.assert_same({"op": "declared_malicious", "findings": FINDINGS}, None)
        for chosen in (["evil", "y"], [], ["trail", "@scope/bad"], ["\ud800", "evil"]):
            self.assert_same({"op": "dropping", "findings": FINDINGS, "chosen": chosen}, None)

    def test_the_same_manifests_are_found_planned_rewritten_and_cleared(self):
        self.assert_same({"op": "manifests"})
        for relative in ("package.json", "a/b/package.json", "bad/package.json", "big/package.json", "d-package.json",
                         "e/package.json", "f/package.json", "missing/package.json", "../escape/package.json", "c/package.json",
                         "odd\udcff/package.json", "s/package.json"):
            for names in (["evil"], [], ["\ud800"]):
                self.assert_same({"op": "proposed_text", "relative": relative, "names": names})
        for within in (None, {"a/package.json": ["evil"], "c/package.json": ["kept"], "odd\udcff/package.json": ["evil"]}, {}):
            self.assert_same({"op": "drop_dependencies", "names": ["evil", "@scope/bad"], "within": within})
        self.assert_same({"op": "drop_dependencies", "names": [], "within": None})
        self.assert_same({"op": "drop_dependencies", "names": ["\ud800"], "within": None})
        cleared = [finding("c/package.json", name="@scope/bad"), finding("bad/package.json"), finding("a/b/package.json", name="left")]
        self.assert_same({"op": "manifests_cleared", "findings": FINDINGS + cleared,
                          "rewritten": ["package.json", "a/package.json", "bad/package.json", "a/b/package.json", "c/package.json", "none",
                                        "odd\udcff/package.json"]})

    KEEPS = [[], ["dist/kept"], ["./node_modules/keep-me/", "nothere", "../x", "/abs", "", ".", "link-dir", " dist ", "a\\b"],
             ["build"], ["node_modules"], ["pkg"], ["odd\udcff", "p\udcfe/node_modules", "gone\udcff"]]

    def test_the_kept_folders_are_read_as_main_reads_them(self):
        for keep in self.KEEPS:
            with self.subTest(keep=keep):
                for op in ("kept_paths", "unmatched_keep", "build_output_dirs", "derived_paths"):
                    self.assert_same({"op": op, "keep": keep})
                for path in ("dist/kept/k.js", "dist", "node_modules/keep-me", "node_modules", "a", "nowhere", "odd\udcff", "p\udcfe/node_modules"):
                    self.assert_same({"op": "kept_by_operator", "keep": keep, "path": path})
                    self.assert_same({"op": "holds_a_kept_path", "keep": keep, "path": path})

    def test_a_confirmed_infection_is_removed_as_main_removes_it(self):
        for keep in self.KEEPS:
            for remove_lockfiles, lockfile_root in ((True, None), (False, None), (True, "proof")):
                with self.subTest(keep=keep, lockfiles=remove_lockfiles, proof=lockfile_root):
                    self.assert_same({"op": "remove_confirmed", "keep": keep, "remove_lockfiles": remove_lockfiles,
                                      "lockfile_root": lockfile_root},
                                     left_behind_a_link="bun.lock" if remove_lockfiles and lockfile_root is None else "")
        self.assert_same({"op": "remove_confirmed"}, lambda root: None)
        self.assert_same({"op": "remove_confirmed"}, lambda root: root.rmdir())

    def test_a_generated_tree_and_lockfiles_go_as_main_removes_them(self):
        for keep in ([], ["dist/kept"]):
            for tracked, confirms in (((), None), (["dist/app.js", "dist/kept/k.js"], []), (["dist/app.js"], ["dist/app.js"])):
                self.assert_same({"op": "remove_generated", "tree": "dist", "keep": keep, "tracked": list(tracked), "confirms": confirms})
            self.assert_same({"op": "remove_generated", "tree": ".next", "keep": keep})
            self.assert_same({"op": "remove_lockfiles_of", "keep": keep})
        self.assert_same({"op": "lockfiles_under"})

    def test_the_lockfile_stays_on_the_same_runners(self):
        for env in ({}, {"CI": "true"}, {"CI": "0"}, {"GITHUB_ACTIONS": "x"}, {"RUNNER_OS": ""}, {"BUILDKITE": "1"}):
            self.assert_same({"op": "lockfile_stays", "env": env}, None)


if __name__ == "__main__":
    unittest.main()
