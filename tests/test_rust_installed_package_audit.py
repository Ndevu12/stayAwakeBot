"""saw-detect runs the installed-package audit exactly as main does: it stops with main's error where main stops,
and finds every finding kind main finds."""
import unittest

from tests import test_rust_installed_package_audit_npm as npm_trees
from tests import test_rust_installed_package_audit_python as python_trees
from tests import test_rust_installed_package_audit_scripts as scripts
from tests.support.installed_package_audit_cases import (InstalledPackageAuditCase, install_packages, npm_lock,
                                                         read_findings, write_file, write_venv)


class InstalledPackageAuditMatchesMain(InstalledPackageAuditCase):

    def test_a_scan_main_stops_part_way_stops_with_the_same_error(self):
        for name, record in (("stops", "pkg/__init__.py," + "x" * 140_000 + ",1\n"), ("reads", "pkg/__init__.py,,\n")):
            folder = self.folder(name)
            npm_lock(folder, {})
            install_packages(folder, {"ghost": "1.0.0"})
            write_file(write_venv(folder, {"pkg": "1.0.0"}) / "pkg-1.0.0.dist-info" / "RECORD", record)
            self.case(f"{name}: a RECORD after a ghost", folder)
        self.assert_probe_matches()
        self.assertEqual([main.get("error") for main in self.expected], ["field larger than field limit (131072)"] * 2 + [None] * 2)
        self.assertEqual({finding["signature_id"] for finding in read_findings(self.expected[-1])}, {"ghost-package"})

    def test_each_finding_kind_is_found_by_both(self):
        npm_trees.NpmTreesAreAuditedAsMain.test_npm_trees_are_audited_as_main_audits_them(self)
        python_trees.PythonTreesAreAuditedAsMain.test_python_trees_are_audited_as_main_audits_them(self)
        scripts.ScriptsAndLoadersAreFoundAsMain.test_install_scripts_and_loader_fingerprints_are_found_as_main_finds_them(self)
        found = {finding["signature_id"] for main in self.expected for finding in read_findings(main)}
        notes = [note for main in self.expected for note in main["notes"]]
        self.assertTrue({"malicious-installed-package", "ghost-package", "seeded-bad", "malicious-dependency",
                         "tampered-installed-package", "installed-lifecycle-hook", "installed-entry-loader"} <= found, found)
        self.assertTrue(notes)


if __name__ == "__main__":
    unittest.main()
