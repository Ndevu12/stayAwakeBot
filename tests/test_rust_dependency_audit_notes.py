"""saw-detect notes each ecosystem a project declares without a lockfile, and a database too old to trust, exactly as
main's dependency audit notes them."""
import json
import unittest

from tests.support.dependency_audit_cases import EVERY_OPTION, MANIFESTS_ONLY, DependencyAuditCase


class UnauditedProjectsAreNotedAsMain(DependencyAuditCase):

    def test_projects_without_lockfiles_are_noted_as_main_notes_them(self):
        held = "A Rust project is here. If it declares dependencies, commit a lockfile so saw can audit them."
        folders = (self._project("manifests", MANIFESTS_ONLY), self._project("empty", {}),
                   self._project("clean", {"package-lock.json": json.dumps({"packages": {"node_modules/clean": {"version": "1"}}})}))
        cases = [(folder, self.databases[database], options, None, notes, ())
                 for folder in folders for database in ("fresh", "stale", "empty", "missing") for options in EVERY_OPTION for notes in ((), (held,))]
        expected = self.assert_same_as_main(cases)
        self.assertTrue(any("Dart/Flutter" in note for answer in expected for note in answer.get("coverage_notes", [])))


if __name__ == "__main__":
    unittest.main()
