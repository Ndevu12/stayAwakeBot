"""The engine's local target gives the symlink matcher the links main's matcher grades: the same
paths, targets, resolved places and folders, and the same places the repository runs code from."""
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.matchers import symlink
from stayawake.bots.security.targets.base import ScanOptions
from stayawake.bots.security.targets.local import LocalRepoTarget
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.support.symlink_cases import write_symlink_cases

SIGNATURES = [{"id": "symlink-write-redirect"}, {"id": "symlink-escapes-repo"}]
LEFT_OUT = ["node_modules", "dist"]


def mains_links(request: dict) -> dict:
    """List the links main's symlink matcher grades. Takes the request the probe is sent. Returns
    them in the probe's form."""
    include_only = request["include_only"]
    target = LocalRepoTarget(request["root"], "folder", ScanOptions(exclude_dirs=set(request["exclude_dirs"])),
                         include_only=tuple(include_only) if include_only is not None else None,
                         within=request["within"])
    target.names_one_file = request["names_one_file"]
    graded = []

    def recording(rel, raw, resolved, root, redirect, escape, is_dir, runs_from=None):
        graded.append([rel, raw, str(resolved), is_dir, escape is None])

    with mock.patch.object(symlink, "_graded", recording):
        symlink.SymlinkMatcher().scan(target, SIGNATURES)
    return {"root": str(target.root.resolve()), "runs_from": sorted(symlink.exec_paths(target.root)),
            "links": graded}


def resolved_here(root: str, link: list) -> bool:
    """Tell whether this Python resolves a link. Takes the root and the link. Returns the answer:
    Pythons before 3.13 raise on a link that loops, and main skips it there, where the Rust follows
    the newest Python."""
    try:
        (Path(root) / link[0]).resolve()
    except (OSError, RuntimeError):
        return False
    return True


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class LocalTargetLinksMatchMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "local_target_probe")

    def setUp(self):
        super().setUp()
        self.repo = write_symlink_cases(self.root)
        self.new_repo("linked", core__hooksPath="../outside/tools")
        os.symlink("/etc/passwd", self.root / "outside" / "tools" / "inside-a-linked-folder")
        (self.repo / "dist").mkdir()
        os.symlink("/etc/hosts", self.repo / "dist" / "in-a-left-out-folder")

    def compare(self, root: Path, within=None, include_only=None, names_one_file=False) -> dict:
        request = {"root": str(root), "within": within, "include_only": include_only,
                   "names_one_file": names_one_file, "exclude_dirs": LEFT_OUT}
        main = mains_links(request)
        rust = json.loads(subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True,
                                         text=True, check=True).stdout)
        rust["links"] = [link for link in rust["links"] if resolved_here(request["root"], link)]
        self.assertEqual(main, rust)
        return rust

    def test_a_whole_repository_gives_the_links_main_grades(self):
        found = self.compare(self.repo)
        self.assertIn(str((self.root / "outside" / "tools").resolve()), found["runs_from"])
        self.assertIn(["node_modules", "../outside/tools", str((self.root / "outside" / "tools").resolve()), True, True],
                      found["links"])
        self.assertNotIn("dist/in-a-left-out-folder", [link[0] for link in found["links"]])
        self.assertNotIn("shared/tools/inside-a-linked-folder", [link[0] for link in found["links"]])

    def test_a_folder_under_the_root_gives_its_own_links(self):
        found = self.compare(self.repo, within="docs")
        self.assertEqual({"docs/latest", "docs/readme-link.md"}, {link[0] for link in found["links"]})

    def test_a_narrowed_reading_still_gives_every_link(self):
        self.assertEqual(self.compare(self.repo)["links"], self.compare(self.repo, include_only=["readme.md"])["links"])

    def test_a_named_file_gives_only_its_own_link(self):
        found = self.compare(self.repo, include_only=["shared/tools", "node_modules", "keys", "readme.md", "docs/latest"],
                             names_one_file=True)
        self.assertEqual(["shared/tools", "node_modules", "keys", "docs/latest"], [link[0] for link in found["links"]])

    def test_a_folder_outside_any_repository_names_no_place_it_runs_code_from(self):
        plain = self.root / "plain"
        plain.mkdir()
        os.symlink("../.ssh/authorized_keys", plain / "keys")
        self.assertEqual([], self.compare(plain)["runs_from"])


if __name__ == "__main__":
    unittest.main()
