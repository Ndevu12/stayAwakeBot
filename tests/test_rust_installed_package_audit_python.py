"""saw-detect audits Python trees and their RECORD integrity exactly as main's installed-package audit does."""
import unittest

from tests.support.installed_package_audit_cases import (GHOST, MAL, InstalledPackageAuditCase, record_sha, write_file,
                                                         write_venv)


class PythonTreesAreAuditedAsMain(InstalledPackageAuditCase):

    def test_python_trees_are_audited_as_main_audits_them(self):
        venv = self.folder("venv")
        write_venv(venv, {"evil": "9.9.9", "requests": "2.31.0", "Flask_Foo": "1.0.0"})
        write_venv(venv, {"egg": "1.0"}, venv="backend/env", info="egg-info")
        write_file(venv / "requirements.txt", "requests==2.31.0\n")
        self.case("venv", venv)
        self.case("venv, real signatures", venv, *self.real)
        record = self.folder("record")
        site = write_venv(record, {"pkg": "1.0.0"})
        rows = []
        for rel, data in (("pkg/__init__.py", b"clean = 1\n"), ("pkg/mod.py", b"y\n"), ("pkg/gone.py", b"z\n")):
            write_file(site / rel, data)
            rows.append(f"{rel},{record_sha(data)},{len(data)}")
        rows += ["pkg/__init__.pyc,,", "../../../../../../etc/hosts,sha256=deadbeef,"]
        write_file(site / "pkg-1.0.0.dist-info" / "RECORD", "\n".join(rows) + "\n")
        write_file(site / "pkg" / "mod.py", b"y\nimport os\n")
        write_file(site / "pkg" / "__init__.pyc", b"regenerated")
        (site / "pkg" / "gone.py").unlink()
        self.case("record", record)
        self.case("record without the tamper signature", record, served=[MAL, GHOST])
        self.assert_probe_matches()


if __name__ == "__main__":
    unittest.main()
