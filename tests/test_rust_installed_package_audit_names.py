"""saw-detect reads installed files whose names are not UTF-8 and writes their findings exactly as main's
installed-package audit does."""
import unittest

from tests.support.installed_package_audit_cases import (LONE_SURROGATE, MARKER, InstalledPackageAuditCase, install_packages,
                                                         npm_lock, read_findings, write_file)


class NamesNotUtf8AreAuditedAsMain(InstalledPackageAuditCase):

    def test_files_whose_names_are_not_utf8_are_read_and_written_as_main(self):
        named = self.folder("not-utf8")
        npm_lock(named, {"entry": "1.0.0", "deep": "1.0.0"})
        install_packages(named, {"entry": {"name": "entry", "version": "1.0.0", "main": "\udcff.js"},
                         "deep": {"name": "deep", "version": "1.0.0", "main": "index.js"},
                         "gh\udcfbost": {"name": "ghost", "version": "1.0.0"}})
        write_file(named / "node_modules" / "entry" / "\udcff.js", f"const x = {MARKER};\n")
        write_file(named / "node_modules" / "deep" / "index.js", "module.exports=1;\n")
        write_file(named / "node_modules" / "deep" / "lib" / "\udcfe.js", f"const x = {MARKER};\n")
        self.case("names not UTF-8", named, *self.real)
        self.assert_probe_matches()
        loaders = [[finding for finding in read_findings(main) if finding["signature_id"] == "installed-entry-loader"]
                   for main in self.expected]
        self.assertEqual([len(found) for found in loaders], [1, 2])
        self.assertTrue(all(LONE_SURROGATE.search(finding["path"]) and LONE_SURROGATE.search(finding["evidence"])
                            for found in loaders for finding in found), loaders)
        ghosts = [finding["path"] for main in self.expected for finding in read_findings(main)
                  if finding["signature_id"] == "ghost-package"]
        self.assertTrue(ghosts and all(LONE_SURROGATE.search(path) for path in ghosts), ghosts)


if __name__ == "__main__":
    unittest.main()
