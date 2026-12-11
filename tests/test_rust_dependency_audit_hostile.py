"""saw-detect audits hostile advisories and every lockfile format exactly as main's dependency audit does, or raises
the same exception."""
import json
import unittest

from tests.support.dependency_audit_cases import ADVISORIES_OFF, ADVISORIES_ON, LONE_SURROGATE, DependencyAuditCase, read_findings
from tests.support.lockfile_cases import write_lockfile_cases


class HostileInputIsAuditedAsMain(DependencyAuditCase):

    def test_hostile_advisories_and_lockfiles_are_audited_or_raise_as_main(self):
        hostile = self._project("hostile", {"package-lock.json": json.dumps(
            {"packages": {"node_modules/lodash": {"version": "4.17.15"}, "node_modules/sur\udc80": {"version": "1.0.0"},
                          "node_modules/both": {"version": "1.0.0"}}})})
        aliased = self._project("aliased", {"package-lock.json": json.dumps({"packages": {"node_modules/aliased": {"version": "1.0.0"}}})})
        cases = [(folder, self.databases["hostile"], options, None, (), ()) for folder in (hostile, aliased) for options in (ADVISORIES_ON, ADVISORIES_OFF)]
        cases += [(folder, self.databases["fresh"], ADVISORIES_ON, None, (), ()) for folder in write_lockfile_cases(self.work / "cases")]
        expected = self.assert_same_as_main(cases)
        self.assertTrue(any("error" in answer for answer in expected))
        found = [f for answer in expected for f in read_findings(answer)]
        for field in ("evidence", "fix_advice", "package_name"):
            self.assertTrue(any(LONE_SURROGATE.search(f[field] or "") for f in found), field)


if __name__ == "__main__":
    unittest.main()
