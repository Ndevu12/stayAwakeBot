"""saw-detect audits a project's dependencies exactly as main's dependency audit does: the same findings in the same
order, with the same fix text, commands and links, the same coverage notes and the same database warnings, for a project
locking a package in every ecosystem, against whole, missing, stale, broken, tampered and hostile databases, with each
scan option and each signature set."""
import unittest

from tests.support.dependency_audit_cases import (ADVISORIES_ON, EVERY_ECOSYSTEM_FLAGGED, EVERY_OPTION, EXTERNAL, STAND_IN_EXTERNAL,
                                                  DependencyAuditCase, every_ecosystem, read_findings)


class EveryEcosystemIsAuditedAsMain(DependencyAuditCase):

    def test_every_ecosystem_against_every_database_and_option_is_audited_as_main(self):
        project = self._project("every", every_ecosystem(self.known_bad))
        cases = [(project, database, options, None, (), STAND_IN_EXTERNAL) for database in self.databases.values() for options in EVERY_OPTION]
        expected = self.assert_same_as_main(cases)
        fresh = read_findings(expected[0])
        self.assertLessEqual(EVERY_ECOSYSTEM_FLAGGED, {f["package_name"] for f in fresh})
        self.assertEqual({f["dependency_state"] for f in fresh}, {"malicious", "vulnerable"})
        self.assertTrue(any(f["fix_command"] for f in fresh) and any(f["fixed_version"] for f in fresh))
        self.assertTrue(any("days old" in note for answer in expected for note in answer.get("coverage_notes", [])))
        self.assertTrue(any(answer["warnings"] for answer in expected))
        self.assertTrue(any(f["path"] == "." for answer in expected for f in read_findings(answer)))

    def test_each_signature_set_is_audited_as_main(self):
        project = self._project("every", every_ecosystem(self.known_bad))
        cases = [(project, self.databases[database], options, path, (), STAND_IN_EXTERNAL)
                 for path in self.signatures.values() for database in ("fresh", "stale", "empty", "missing") for options in (ADVISORIES_ON, EXTERNAL)]
        self.assert_same_as_main(cases)


if __name__ == "__main__":
    unittest.main()
