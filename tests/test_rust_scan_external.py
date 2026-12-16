"""The Rust `saw scan -x/--external` runs the installed auditors main runs and folds their vulnerabilities into the
report as main does: the same streams, status, report files, and the same command run in the same folder. Each
auditor here is a script that keeps each command and folder it ran with and prints a set output: no real auditor
and no network."""
import json
import os
import shutil
import unittest

from tests.support.dependency_audit_cases import built_database
from tests.support.gitrepo import GitSandbox
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides

SYSTEM_FOLDERS = "/usr/bin:/bin"
AUDITOR = """#!/bin/sh
here=$(pwd -P)
mkdir -p "$AUDITOR_RECORDS"
{
printf 'argv:'
for word in "$0" "$@"
do
printf ' [%s]' "$word"
done
printf '\\nfolder: %s\\n' "$here"
} >> "$AUDITOR_RECORDS/$(basename "$here")"
if [ -f "$AUDITOR_OUTPUT" ]
then
cat "$AUDITOR_OUTPUT"
fi
exit "${AUDITOR_STATUS:-1}"
"""
LOCKED = {"lodash": "4.17.15", "shaky": "2.0.0", "left-pad": "1.3.0"}


def vulnerability(advisory_id: str, severity: str = None) -> dict:
    """Write one vulnerability as osv-scanner reports it. Takes its id and severity label. Returns it."""
    return {"id": advisory_id, **({"database_specific": {"severity": severity}} if severity else {})}


def package(name: str, version: str, ecosystem: str, *vulnerabilities: dict) -> dict:
    """Write one package entry of an osv-scanner report. Takes the package and its vulnerabilities. Returns it."""
    return {"package": {"name": name, "version": version, "ecosystem": ecosystem}, "vulnerabilities": list(vulnerabilities)}


REPORT = {"results": [
    {"source": {"path": "/elsewhere/package-lock.json", "type": "lockfile"}, "packages": [
        package("lodash", "4.17.15", "npm", vulnerability("CVE-2020-8203", "HIGH"), vulnerability("GHSA-jf85-cpcp-j695", "critical"),
                vulnerability(""), vulnerability("GHSA-jf85-cpcp-j695")),
        package("shaky", "2.0.0", "npm", vulnerability("CVE-2024-9", "moderate"), vulnerability("OSV-2024-77", "unknown")),
        package("", "1.0.0", "npm", vulnerability("CVE-2024-1")),
        package("requests", "2.0.0", "PyPI", vulnerability("PYSEC-2023-74", "low"))]},
    {"source": None, "packages": [package("left-pad", "1.3.0", "npm", vulnerability("CVE-2099-1", "low"))]},
    {"packages": None}]}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheExternalAuditIsRunAndFoldedInAsMainDoesIt(BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"
        self.auditors = self.root / "auditors"
        write(self.auditors / "osv-scanner", AUDITOR).chmod(0o755)
        self.project = self.locked(self.root / "targets" / "project")
        self.database = {"SAW_ADVISORY_CACHE_DIR": str(built_database(self.root / "advisories", "2026-12-14T00:00:00+00:00"))}

    def locked(self, folder):
        """Write a project whose lockfile pins the packages the reports name. Takes its folder. Returns it."""
        lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, **{f"node_modules/{n}": {"version": v} for n, v in LOCKED.items()}}}
        write(folder / "package-lock.json", json.dumps(lock))
        write(folder / "package.json", json.dumps({"dependencies": LOCKED}))
        return folder

    def output(self, name: str, content) -> dict:
        """Give the variables of an auditor installed on PATH that prints set output. Takes the output's name and its
        text, bytes or report, None for no output. Returns the variables."""
        written = self.root / "outputs" / name
        if content is not None:
            written.parent.mkdir(exist_ok=True)
            written.write_bytes(content if isinstance(content, bytes) else
                                (content if isinstance(content, str) else json.dumps(content)).encode())
        return {"PATH": f"{self.auditors}:{SYSTEM_FOLDERS}", "AUDITOR_OUTPUT": str(written),
                "AUDITOR_RECORDS": str(self.out / "auditor-runs")}

    def runs(self, answer: dict) -> dict:
        """Read the commands the auditor kept in a run's output folder. Takes the run. Returns them by folder."""
        return {name: entry[1] for name, entry in answer["files"].items() if name.startswith("auditor-runs/")}

    def test_the_vulnerabilities_an_installed_auditor_reports_are_folded_into_the_report(self):
        for argv in [(), ("--json",), ("-d", "reports")]:
            answer = self.both(str(self.project), "-x", *argv, extra=self.output("report", REPORT))
            self.assertEqual(answer["status"], 0)
            self.assertEqual(list(self.runs(answer)), ["auditor-runs/project"])
        self.assertIn("via osv-scanner", self.both(str(self.project), "-x", "--json", extra=self.output("report", REPORT))["stdout"])

    def test_what_the_advisory_database_already_reports_is_left_out_of_what_the_auditor_reports(self):
        variables = {**self.output("report", REPORT), **self.database}
        deduplicated = self.both(str(self.project), "-x", "--json", extra=variables)["stdout"]
        self.assertIn("CVE-2020-8203] (package-lock.json)", deduplicated)
        self.assertNotIn("CVE-2020-8203 (via osv-scanner)", deduplicated)
        self.assertEqual(deduplicated.count("GHSA-jf85-cpcp-j695 (via osv-scanner)"), 1)
        self.both(str(self.project), "-x", extra=variables)
        quiet = self.both(str(self.project), "-x", "--no-advisories", "--json", extra=variables)["stdout"]
        self.assertIn("CVE-2020-8203 (via osv-scanner)", quiet)
        self.both(str(self.project), "-x", "--no-advisories", extra=variables)

    def test_without_the_option_no_auditor_runs_and_without_an_installed_auditor_none_does(self):
        self.assertFalse(self.runs(self.both(str(self.project), "--json", extra={**self.output("report", REPORT), **self.database})))
        absent = {**self.output("report", REPORT), "PATH": SYSTEM_FOLDERS, **self.database}
        for argv in [("--json",), ()]:
            self.assertFalse(self.runs(self.both(str(self.project), "-x", *argv, extra=absent)))

    def test_an_auditor_that_fails_prints_nothing_or_prints_what_is_not_json_adds_nothing(self):
        failed = {**self.output("missing", None), "AUDITOR_STATUS": "2"}
        for variables in [failed, {**self.output("empty", ""), "AUDITOR_STATUS": "0"}, self.output("text", "not json\n")]:
            for argv in [("--json",), ()]:
                self.assertEqual(list(self.runs(self.both(str(self.project), "-x", *argv, extra=variables))), ["auditor-runs/project"])

    def test_several_targets_and_a_repository_run_the_auditor_in_each_folder_a_named_file_in_none(self):
        repository = self.new_repo("locked-repo")
        self.locked(repository)
        self.commit(repository, "lock")
        other = write(self.root / "targets" / "other" / "index.js", "1;\n").parent
        loose = write(self.root / "targets" / "loose" / "run.js", "2;\n")
        targets = [str(self.project), str(other), str(loose), str(repository)]
        variables = {**self.output("report", REPORT), **self.database}
        for jobs in ["1", "2"]:
            answer = self.both(*targets, "-x", "-j", jobs, "--json", extra=variables, any_order=True)
            self.assertEqual(sorted(self.runs(answer)), ["auditor-runs/locked-repo", "auditor-runs/other", "auditor-runs/project"])
            self.both(*targets, "-x", "-j", jobs, extra=variables, any_order=True)
        self.both(str(repository), "-x", extra=variables)
        self.both(str(repository), "-x", "--history", "--json", extra=variables)


if __name__ == "__main__":
    unittest.main()
