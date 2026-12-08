#!/usr/bin/env python3
"""A pnpm 12 install is read against its lockfile (#2082): a lockfile written as more than one YAML
document lists every package its documents list, and a package bundled in a locked parent is the
parent's own, where the parent's lockfile entry names it. A package dropped anywhere else is still
reported off-lockfile."""
from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from stayawake.bots.security.dependencies.resolvers.npm import NpmResolver
from stayawake.bots.security.matchers.installed_package_audit import InstalledPackageAuditMatcher
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from tests.support.gitrepo import GitSandbox

_GHOST = {"id": "ghost-package", "category": "supply-chain-dep", "severity": "high",
          "confidence": "heuristic", "description": "off-lockfile"}
_STORE = "node_modules/.pnpm"


class _NoAdvisories:
    def is_empty(self):
        return True

    def advisory_for(self, purl):
        return None


class _PnpmInstall(GitSandbox):
    def setUp(self):
        super().setUp()
        self.project = self.owned(self.root / "demo")
        self.project.mkdir()

    def manifest(self, rel: str, manifest: dict) -> None:
        self.write(self.project, f"{rel}/package.json", json.dumps(manifest))

    def install(self, name: str, version: str, **manifest) -> str:
        """Install a package the way pnpm does: in its store folder, linked from node_modules."""
        home = f"{_STORE}/{name.replace('/', '+')}@{version}/node_modules/{name}"
        self.manifest(home, {"name": name, "version": version, **manifest})
        link = self.project / "node_modules" / name
        link.parent.mkdir(parents=True, exist_ok=True)
        if not link.exists():
            os.symlink(os.path.relpath(self.project / home, link.parent), link)
        return home

    def lockfile(self, text: str) -> None:
        self.write(self.project, "pnpm-lock.yaml", text)

    def off_lockfile(self) -> set[str]:
        """The folders of the packages reported off-lockfile."""
        target = LocalRepoTarget(self.project, str(self.project), ScanOptions())
        found = InstalledPackageAuditMatcher(store_factory=lambda s: _NoAdvisories()).scan(target, [_GHOST])
        return {f.path.removesuffix("/package.json") for f in found}

    def names(self) -> set[str]:
        return {path.split("/node_modules/")[-1] for path in self.off_lockfile()}


_TWO_DOCUMENTS = """---
lockfileVersion: '9.0'
packages:
  pnpm@12.21.0:
    resolution: {integrity: sha512-BBBB}
---
lockfileVersion: '9.0'
packages:
  left-pad@1.3.0:
    resolution: {integrity: sha512-AAAA}
"""


@unittest.skipIf(os.name == "nt", "pnpm's links need privileges on Windows")
class ALockfileWrittenAsTwoDocuments(_PnpmInstall):
    def test_lists_what_each_document_lists(self):
        self.manifest(".", {"name": "demo", "dependencies": {"left-pad": "^1.3.0"}})
        self.install("left-pad", "1.3.0")
        self.lockfile(_TWO_DOCUMENTS)
        self.assertEqual(self.names(), set())

    def test_a_package_neither_document_lists_is_still_reported(self):
        self.manifest(".", {"name": "demo"})
        self.install("left-pad", "1.3.0")
        self.install("dropped", "1.0.0")
        self.lockfile(_TWO_DOCUMENTS)
        self.assertEqual(self.names(), {"dropped"})

    def test_the_dependency_audit_reads_every_document(self):
        listed = NpmResolver()._pnpm_lock_deps(_TWO_DOCUMENTS)
        self.assertIn(("left-pad", "1.3.0"), listed)
        self.assertIn(("pnpm", "12.21.0"), listed)

    def test_a_document_that_does_not_parse_lists_nothing(self):
        self.assertEqual(NpmResolver()._pnpm_lock_deps(_TWO_DOCUMENTS + "---\n: [\n"), [])


_BUNDLES_CHILD = """lockfileVersion: '9.0'
packages:
  parent@1.0.0:
    resolution: {integrity: sha512-AAAA}
    bundledDependencies:
      - child
      - '@scope/kid'
  other@1.0.0:
    resolution: {integrity: sha512-CCCC}
"""


@unittest.skipIf(os.name == "nt", "pnpm's links need privileges on Windows")
class APackageBundledInALockedParent(_PnpmInstall):
    def setUp(self):
        super().setUp()
        self.manifest(".", {"name": "demo", "dependencies": {"parent": "^1.0.0", "other": "^1.0.0"}})
        self.parent = self.install("parent", "1.0.0", bundledDependencies=["child", "@scope/kid"])
        self.other = self.install("other", "1.0.0", bundledDependencies=["child"])
        self.lockfile(_BUNDLES_CHILD)

    def test_is_the_parents_own(self):
        self.manifest(f"{self.parent}/node_modules/child", {"name": "child", "version": "2.0.0"})
        self.manifest(f"{self.parent}/node_modules/@scope/kid", {"name": "@scope/kid", "version": "1.0.0"})
        self.assertEqual(self.names(), set())

    def test_inside_a_parent_whose_lockfile_entry_does_not_bundle_it_is_reported(self):
        self.manifest(f"{self.other}/node_modules/child", {"name": "child", "version": "2.0.0"})
        self.assertEqual(self.off_lockfile(), {f"{self.other}/node_modules/child"})

    def test_a_name_the_parent_does_not_bundle_is_reported(self):
        self.manifest(f"{self.parent}/node_modules/stranger", {"name": "stranger", "version": "1.0.0"})
        self.assertEqual(self.names(), {"stranger"})

    def test_anywhere_but_directly_in_the_parent_is_reported(self):
        self.manifest("node_modules/child", {"name": "child", "version": "2.0.0"})
        self.manifest(f"{self.parent}/node_modules/child/node_modules/child",
                      {"name": "child", "version": "2.0.0"})
        self.assertEqual(self.off_lockfile(), {"node_modules/child",
                                               f"{self.parent}/node_modules/child/node_modules/child"})

    def test_a_package_in_a_folder_not_named_for_it_is_reported(self):
        self.manifest(f"{self.parent}/node_modules/innocent", {"name": "child", "version": "2.0.0"})
        self.assertEqual(self.off_lockfile(), {f"{self.parent}/node_modules/innocent"})

    def test_a_lockfile_in_another_project_does_not_vouch(self):
        self.lockfile(_BUNDLES_CHILD.replace("      - child\n", ""))
        self.write(self.project, "tools/pnpm-lock.yaml", _BUNDLES_CHILD)
        self.manifest(f"{self.parent}/node_modules/child", {"name": "child", "version": "2.0.0"})
        self.assertEqual(self.off_lockfile(), {f"{self.parent}/node_modules/child"})

    def test_a_manifest_that_only_claims_to_be_the_parent_does_not_vouch(self):
        for forged in ("node_modules/evil", f"{_STORE}/other@1.0.0/node_modules/other/node_modules/zz",
                       f"{_STORE}/parent@1.0.0/node_modules/evil"):
            with self.subTest(forged=forged):
                self.manifest(forged, {"name": "parent", "version": "1.0.0"})
                self.manifest(f"{forged}/node_modules/child", {"name": "child", "version": "6.6.6"})
                self.assertIn(f"{forged}/node_modules/child", self.off_lockfile())

    def test_a_parent_copied_out_of_the_store_does_not_vouch(self):
        os.unlink(self.project / "node_modules" / "parent")
        self.manifest("node_modules/parent", {"name": "parent", "version": "1.0.0"})
        self.manifest("node_modules/parent/node_modules/@scope/kid", {"name": "@scope/kid", "version": "0.0.1"})
        self.assertIn("node_modules/parent/node_modules/@scope/kid", self.off_lockfile())

    def test_a_scoped_parent_in_the_store_vouches(self):
        scoped = self.install("@s/parent", "1.0.0")
        self.lockfile(_BUNDLES_CHILD + "  '@s/parent@1.0.0':\n    resolution: {integrity: sha512-DDDD}\n"
                      "    bundledDependencies:\n      - child\n")
        self.manifest(f"{scoped}/node_modules/child", {"name": "child", "version": "2.0.0"})
        self.assertNotIn(f"{scoped}/node_modules/child", self.off_lockfile())

    def test_a_parent_the_lockfile_lists_at_another_version_does_not_vouch(self):
        forged = self.install("parent", "9.9.9")
        self.manifest(f"{forged}/node_modules/child", {"name": "child", "version": "2.0.0"})
        self.assertIn(f"{forged}/node_modules/child", self.off_lockfile())


if __name__ == "__main__":
    unittest.main()
