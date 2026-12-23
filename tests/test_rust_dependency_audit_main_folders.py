"""saw-detect audits every folder main's own dependency tests build exactly as main's dependency audit does."""
import unittest

from tests.support.dependency_audit_cases import ADVISORIES_OFF, ADVISORIES_ON, EXTERNAL, STAND_IN_EXTERNAL, DependencyAuditCase, main_test_folders


class MainsTestFoldersAreAuditedAsMain(DependencyAuditCase):

    def test_every_folder_mains_dependency_tests_build_is_audited_as_main(self):
        (self.work / "main").mkdir()
        folders = main_test_folders(str(self.work / "main"))
        self.assertGreater(len(folders), 30)
        cases = [(folder, self.databases[database], options, None, (), STAND_IN_EXTERNAL)
                 for folder in folders for database, options in (("fresh", ADVISORIES_ON), ("stale", ADVISORIES_OFF), ("fresh", EXTERNAL))]
        self.assert_same_as_main(cases, not_parsed={"pnpm-lock.yaml": "npm", "Pipfile.lock": "Python", "poetry.lock": "Python"})


if __name__ == "__main__":
    unittest.main()
