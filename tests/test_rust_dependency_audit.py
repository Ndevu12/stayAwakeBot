"""saw-detect audits a project's dependencies exactly as main's dependency audit does: the same findings
in the same order, with the same fix text, commands and links, the same coverage notes and the same
database warnings, or the same exception, over every folder main's own tests build and every lockfile
format, against whole, missing, stale, broken, tampered and hostile databases, with each scan option."""
import datetime
import importlib
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.dependencies import db
from stayawake.bots.security.dependencies.resolvers import npm as npm_resolver_module
from stayawake.bots.security.dependencies import external as external_auditors
from stayawake.bots.security.dependencies.external import ExternalFinding
from stayawake.bots.security.dependencies.store import AdvisoryStore
from stayawake.bots.security.matchers.dependency_audit import DependencyAuditMatcher
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from tests.bots.security._osv_fixtures import mal_record, osv_zip, vuln_record
from tests.support.lockfile_cases import write_lockfile_cases
from tests.support.matcher_findings import written
from tests.support.older_pythons import DECODING_TOO_DEEP_FOR_PYTHON_3_11, decoding_as_deep_as_python_3_12, worded_as_this_python_words_it
from tests.support.rust_probe import ProbeCase
from tests.test_rust_advisory_database import _NOW, _FixedNow, _lines, _manifest, _stored, _write
from tests.test_rust_resolvers import snapshot

MAIN_TEST_MODULES = ("test_dependency_audit", "test_coverage_note_unaudited_ecosystem", "test_advisory_tier", "test_store_corpus",
                     "test_dependency_resolvers", "test_ecosystem_resolvers", "test_pypi_resolver")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_FRESH, _STALE = "2026-12-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"
ADVISORIES_ON, ADVISORIES_OFF = {"dependency_advisories": True}, {"dependency_advisories": False}
EXTERNAL = {"dependency_advisories": True, "external_audit": True}
ONE_FILE = {"dependency_advisories": True, "names_one_file": True}
EVERY_OPTION = (ADVISORIES_ON, ADVISORIES_OFF, EXTERNAL, dict(EXTERNAL, names_one_file=True), ONE_FILE)
EVERY_ECOSYSTEM_FLAGGED = {"evil", "both", "shaky", "nofix", "left-pad", "lodash", "requests", "django", "smallvec", "golang.org/x/text", "rails",
                           "monolog/monolog", "Newtonsoft.Json", "org.apache.logging.log4j:log4j-core", "http", "@scope/pkg", "evilpkg",
                           "evilcrate", "example.com/evil", "evilgem", "evil/pkg", "Evil.Pkg"}
STAND_IN_EXTERNAL = [
    {"ecosystem": "npm", "package": "shaky", "version": "2.0.0", "advisory_id": "CVE-2024-9", "severity": "high", "source_tool": "osv-scanner"},
    {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "advisory_id": "GHSA-jf85-cpcp-j695", "severity": "HIGH",
     "source_tool": "osv-scanner", "source_path": "package-lock.json"},
    {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "advisory_id": "GHSA-jf85-cpcp-j695", "severity": "low", "source_tool": "x"},
    {"ecosystem": "PyPI", "package": "x y", "version": "1", "advisory_id": "OSV 1", "severity": "moderate", "source_tool": "pip-audit"},
]


def _exports() -> dict:
    """Every ecosystem's advisories: malware, advisories with and without a fix, whole-package ones and odd ids."""
    eco = lambda osv, name, low, fix, rid, kind="ECOSYSTEM": vuln_record(name, rid=rid, ecosystem=osv, ranges=[(low, fix)], range_type=kind)  # noqa: E731
    npm = {"m1": mal_record("evil", ["1.0.0"], rid="MAL-2024-1"), "m2": mal_record("both", ["1.0.0"], rid="MAL-2024-2", aliases=["GHSA-mmmm-mmmm-mmmm"]),
           "v1": vuln_record("both", ["1.0.0"], rid="CVE-2024-2"),
           "v2": vuln_record("shaky", rid="CVE-2024-9", ranges=[("0", "2.5.0")], aliases=["GHSA-xxxx-yyyy-zzzz"]),
           "v3": vuln_record("shaky", rid="CVE-2024-10", ranges=[("1.0.0", "2.1.0"), ("2.0.0", "3.0.0")]),
           "v4": vuln_record("nofix", ["1.0.0"], rid="has space", aliases=["CVE-2023-1"]),
           "v5": vuln_record("left-pad", rid="PYSEC-1", ranges=[("0", None)]),
           "v6": vuln_record("lodash", ["4.17.15"], rid="CVE-2020-8203", aliases=["GHSA-p6mc-m468-83gw"]),
           "v7": vuln_record("@scope/pkg", ["1.0.0"], rid="OSV-2024-3")}
    malware = lambda osv, name, version: mal_record(name, [version], rid=f"MAL-{osv}-1", ecosystem=osv)  # noqa: E731
    return {"npm": npm, "pypi": {"v": eco("PyPI", "requests", "0", "2.31.0", "PYSEC-2023-74"), "w": eco("PyPI", "django", "0", "1.2", "CVE-2010-1"),
                                 "m": malware("PyPI", "evilpkg", "1.0")},
            "cargo": {"v": eco("crates.io", "smallvec", "0", "1.6.1", "RUSTSEC-2021-3", "SEMVER"), "m": malware("crates.io", "evilcrate", "1.0.0")},
            "golang": {"v": eco("Go", "golang.org/x/text", "0", "0.3.8", "GO-2022-1059", "SEMVER"), "m": malware("Go", "example.com/evil", "1.0.0")},
            "gem": {"v": eco("RubyGems", "rails", "0", "7.0.5", "CVE-2023-2"), "m": malware("RubyGems", "evilgem", "1.0.0")},
            "composer": {"v": eco("Packagist", "monolog/monolog", "0", "2.0.0", "CVE-2023-3"), "m": malware("Packagist", "evil/pkg", "1.0.0")},
            "nuget": {"v": eco("NuGet", "Newtonsoft.Json", "0", "13.0.1", "GHSA-5crp-9r3c-p9vr"), "m": malware("NuGet", "Evil.Pkg", "1.0.0")},
            "maven": {"v": eco("Maven", "org.apache.logging.log4j:log4j-core", "2.0", "2.15.0", "CVE-2021-44228")},
            "pub": {"v": vuln_record("http", ["0.13.0"], rid="CVE-2020-35669", ecosystem="Pub")}}


def _every_ecosystem(known_bad: str) -> dict:
    """A project locking a package in every ecosystem, each one flagged."""
    bad_name, bad_version = known_bad.rsplit("@", 1)
    locked = {"evil": "1.0.0", "both": "1.0.0", "shaky": "2.0.0", "nofix": "1.0.0", "left-pad": "1.3.0", "lodash": "4.17.15", "clean": "1.0.0",
              bad_name: bad_version, "@scope/pkg": "1.0.0"}
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, **{f"node_modules/{n}": {"version": v} for n, v in locked.items()}}}
    nested = {"lockfileVersion": 1, "dependencies": {"evil": {"version": "1.0.0", "dependencies": {"evil": {"version": "1.0.0"}}}}}
    return {"package-lock.json": json.dumps(lock), "package.json": json.dumps({"dependencies": {"evil": "1.0.0", "shaky": "^2.0.0"}}),
            "sub/package-lock.json": json.dumps(nested), "requirements.txt": "requests==2.0.0\nDjango==1.0\nevilpkg==1.0\n",
            "Cargo.lock": '[[package]]\nname = "smallvec"\nversion = "1.0.0"\n\n[[package]]\nname = "evilcrate"\nversion = "1.0.0"\n',
            "go.sum": "golang.org/x/text v0.3.0 h1:a=\ngolang.org/x/text v0.3.0/go.mod h1:b=\nexample.com/evil v1.0.0 h1:c=\n",
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n    evilgem (1.0.0)\n",
            "composer.lock": json.dumps({"packages": [{"name": "monolog/monolog", "version": "1.0.0"}, {"name": "evil/pkg", "version": "1.0.0"}]}),
            "packages.lock.json": json.dumps({"dependencies": {"net6.0": {"Newtonsoft.Json": {"resolved": "12.0.1"}, "Evil.Pkg": {"resolved": "1.0.0"}}}}),
            "pom.xml": "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>",
            "pubspec.lock": 'packages:\n  http:\n    source: hosted\n    version: "0.13.0"\n'}


_MANIFESTS_ONLY = {"Cargo.toml": "[package]\nname = 'a'\n", "pyproject.toml": "[project]\nname = 'a'\n", "go.mod": "module x\ngo 1.21\n",
                   "Gemfile": "source 'x'\n", "Gemfile.lock": "GEM\n  specs:\n    rails (7.0.4)\n", "composer.json": "{}",
                   "src/App/App.csproj": "<Project/>", "build.gradle": "", "pubspec.yaml": "name: a\n", "vendor/x/package.json": "{}",
                   "third_party/esbuild/Cargo.toml": "", "package.json": json.dumps({"dependencies": {"left-pad": "^1.0.0"}})}


def _written(found: list) -> list:
    """Write main's findings as the probe does: each lone surrogate of the text fields as U+FFFD."""
    findings = written(found)
    for finding in findings:
        finding.pop("matched_text")
        for key in ("fix_advice", "package_name", "fixed_version"):
            if finding.get(key):
                finding[key] = _LONE_SURROGATE.sub("\ufffd", finding[key])
    return findings


def main_answer(folder: Path, database: Path, options: dict, signatures, notes=(), external=()) -> dict:
    """Run main's dependency audit over a folder against a database folder, with the clock at the test's instant and
    the external auditors standing in. Returns the findings, the notes and the warnings, or the exception's text."""
    db._CORPUS_MEMO.clear()
    target = LocalRepoTarget(folder, "t", ScanOptions(**{k: v for k, v in options.items() if k != "names_one_file"}))
    target.names_one_file = bool(options.get("names_one_file"))
    target.coverage_notes.extend(notes)
    printed = []

    def stand_in(_root, *, seen=()):
        emitted, out = set(seen), []
        for finding in (ExternalFinding(**{"source_path": "", **fields}) for fields in external):
            if finding.key not in emitted:
                emitted.add(finding.key)
                out.append(finding)
        return out
    matcher = DependencyAuditMatcher(store_factory=lambda sigs: AdvisoryStore.default(sigs, cache_dir=database))
    served = load_signatures(signatures).get("dependency-audit", [])
    with mock.patch.object(db, "print", lambda text, **_: printed.append(text), create=True), \
            mock.patch.object(datetime, "datetime", _FixedNow), mock.patch.object(external_auditors, "run_external_audit", stand_in):
        try:
            found = matcher.scan(target, served)
        except Exception as error:  # noqa: BLE001 - the exception is the answer
            return {"error": str(error), "warnings": printed}
        finally:
            db._CORPUS_MEMO.clear()
    return {"findings": _written(found), "coverage_notes": list(target.coverage_notes), "warnings": printed}


def as_main_words_it_here(answer: dict, main: dict) -> dict:
    """Keep the probe's error when it ends with main's exception text, as the running Python words it; the probe
    prefixes the exception's type or the file it came from."""
    if "error" in answer and "error" in main:
        head, _, tail = answer["error"].partition(": ")
        reworded = f"{head}: {worded_as_this_python_words_it([head, tail])[1]}"
        if reworded.endswith(main["error"]) or answer["error"].endswith(main["error"]):
            answer["error"] = main["error"]
    return answer



def main_audits(folder, database, options, signatures, notes, external) -> dict:
    """Audit a folder with main as Python 3.12 and later audit it: a JSON lockfile nested deeper than
    Python 3.11's decoder reads is decoded with that one decoder given 3.12's room, once 3.11 is seen to
    run out of it there. Takes the case. Returns main's answer."""
    answer = main_answer(folder, database, options, signatures, notes, external)
    if answer.get("error") == DECODING_TOO_DEEP_FOR_PYTHON_3_11[1]:
        with mock.patch.object(npm_resolver_module, "load_jsonc", decoding_as_deep_as_python_3_12(npm_resolver_module.load_jsonc)):
            answer = main_answer(folder, database, options, signatures, notes, external)
    return answer

class _RecordingTarget(LocalRepoTarget):
    roots: list = []

    def __init__(self, root, *args, **kwargs):
        _RecordingTarget.roots.append(Path(root))
        super().__init__(root, *args, **kwargs)


def main_test_folders(scratch: str) -> list:
    """Run main's dependency tests with their folders under a scratch folder. Returns each folder they scan."""
    _RecordingTarget.roots = []
    modules = [importlib.import_module(f"tests.bots.security.{name}") for name in MAIN_TEST_MODULES]
    patches = [mock.patch.object(tempfile, "tempdir", scratch)] + [mock.patch.object(m, "LocalRepoTarget", _RecordingTarget) for m in modules]
    for patch in patches:
        patch.start()
    try:
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromModule(module) for module in modules)
        outcome = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    finally:
        for patch in reversed(patches):
            patch.stop()
    if not outcome.wasSuccessful():
        raise AssertionError("main's dependency tests fail on their own")
    return [root for root in dict.fromkeys(_RecordingTarget.roots) if root.is_dir()]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class DependencyAuditMatchesMain(ProbeCase):

    def setUp(self):
        super().setUp()
        self.known_bad = next(s for s in load_signatures()["dependency-audit"] if s.get("known_bad"))["known_bad"][0]
        self.databases = self._databases()
        self.signatures = self._signatures()

    def _project(self, name: str, files: dict) -> Path:
        (self.work / name).mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            (self.work / name / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.work / name / rel).write_text(content, encoding="utf-8")
        return self.work / name

    def _built(self, name: str, generated_at: str) -> Path:
        folder = self.work / "db" / name
        results = [db.update_ecosystem(eco, folder, fetch=lambda _bucket, members=members: osv_zip({f"{key}.json": record for key, record in members.items()}))
                   for eco, members in _exports().items()]
        db.write_manifest(folder, results)
        manifest = json.loads((folder / "manifest.json").read_text())
        (folder / "manifest.json").write_text(json.dumps(dict(manifest, generated_at=generated_at)))
        return folder

    def _databases(self) -> dict:
        fresh, stale, tampered, older = (self._built(name, at) for name, at in (("fresh", _FRESH), ("stale", _STALE), ("tampered", _FRESH), ("older", _FRESH)))
        with (tampered / "records" / "npm.jsonl").open("a") as records:
            records.write(json.dumps(_stored("lodash", ["4.17.15"])) + "\n")
        (older / "manifest.json").write_text(json.dumps(dict(json.loads((older / "manifest.json").read_text()), schema=1)))
        broken = self.work / "db" / "broken"
        broken.mkdir(parents=True)
        (broken / "manifest.json").write_text("{not json")
        hostile = {"npm": _lines(_stored("aliased", ["1.0.0"], aliases=[5]), _stored("lodash", ["4.17.15"], id="GHSA-\ud800", aliases=[0, "", None]),
                                 _stored("sur\udc80", ["1.0.0"], id="CVE-\udc80"), _stored("both", ["1.0.0"], malicious=True, id="MAL-\ud800"))}
        return {"fresh": fresh, "stale": stale, "tampered": tampered, "older": older, "broken": broken, "missing": self.work / "db" / "missing",
                "hostile": _write(self.work / "db" / "hostile", hostile, _manifest(hostile)), "empty": _write(self.work / "db" / "empty", {}, _manifest({}))}

    def _signatures(self) -> dict:
        packaged = load_signatures()["dependency-audit"]
        malware = next(s for s in packaged if s.get("corpus"))
        advisory = next(s for s in packaged if s.get("advisory_corpus"))
        sets = {"no-seed": [{k: v for k, v in malware.items() if k != "known_bad"}, advisory], "malware-only": [malware],
                "seed-only": [{k: v for k, v in malware.items() if k != "corpus"}], "advisories-only": [advisory]}
        paths = {None: None}
        for name, signatures in sets.items():
            paths[name] = self.work / f"{name}.yml"
            paths[name].write_text(json.dumps({"version": 1, "signatures": signatures}))
        return paths

    def assert_same_as_main(self, cases: list) -> list:
        requests, expected = [], []
        for folder, database, options, signatures, notes, external in cases:
            target = LocalRepoTarget(folder, "t", ScanOptions())
            requests.append({"kind": "dependency-audit", "signatures": None if signatures is None else str(signatures), "database": str(database),
                             "now": _NOW, "options": options, "coverage_notes": list(notes), "external": list(external), **snapshot(target)})
            expected.append(main_audits(folder, database, options, signatures, notes, external))
        answers = [as_main_words_it_here(answer, main) for answer, main in zip(self.probe(requests), expected)]
        differing = [(case[0].name, case[1].name, case[2], json.dumps(mine)[:900], json.dumps(main)[:900])
                     for case, mine, main in zip(cases, answers, expected) if mine != main]
        self.assertEqual(differing[:2], [], f"{len(differing)} of {len(cases)} audits differ")
        return expected

    def test_every_ecosystem_against_every_database_and_option_is_audited_as_main(self):
        project = self._project("every", _every_ecosystem(self.known_bad))
        cases = [(project, database, options, None, (), STAND_IN_EXTERNAL) for database in self.databases.values() for options in EVERY_OPTION]
        expected = self.assert_same_as_main(cases)
        fresh = expected[0]["findings"]
        self.assertLessEqual(EVERY_ECOSYSTEM_FLAGGED, {f["package_name"] for f in fresh})
        self.assertEqual({f["dependency_state"] for f in fresh}, {"malicious", "vulnerable"})
        self.assertTrue(any(f["fix_command"] for f in fresh) and any(f["fixed_version"] for f in fresh))
        self.assertTrue(any("days old" in note for answer in expected for note in answer.get("coverage_notes", [])))
        self.assertTrue(any(answer["warnings"] for answer in expected))
        self.assertTrue(any(f["path"] == "." for answer in expected for f in answer.get("findings", [])))

    def test_each_signature_set_is_audited_as_main(self):
        project = self._project("every", _every_ecosystem(self.known_bad))
        cases = [(project, self.databases[database], options, path, (), STAND_IN_EXTERNAL)
                 for path in self.signatures.values() for database in ("fresh", "stale", "empty", "missing") for options in (ADVISORIES_ON, EXTERNAL)]
        self.assert_same_as_main(cases)

    def test_projects_without_lockfiles_are_noted_as_main_notes_them(self):
        held = "A Rust project is here. If it declares dependencies, commit a lockfile so saw can audit them."
        folders = (self._project("manifests", _MANIFESTS_ONLY), self._project("empty", {}),
                   self._project("clean", {"package-lock.json": json.dumps({"packages": {"node_modules/clean": {"version": "1"}}})}))
        cases = [(folder, self.databases[database], options, None, notes, ())
                 for folder in folders for database in ("fresh", "stale", "empty", "missing") for options in EVERY_OPTION for notes in ((), (held,))]
        expected = self.assert_same_as_main(cases)
        self.assertTrue(any("Dart/Flutter" in note for answer in expected for note in answer.get("coverage_notes", [])))

    def test_hostile_advisories_and_lockfiles_are_audited_or_raise_as_main(self):
        hostile = self._project("hostile", {"package-lock.json": json.dumps(
            {"packages": {"node_modules/lodash": {"version": "4.17.15"}, "node_modules/sur\udc80": {"version": "1.0.0"},
                          "node_modules/both": {"version": "1.0.0"}}})})
        aliased = self._project("aliased", {"package-lock.json": json.dumps({"packages": {"node_modules/aliased": {"version": "1.0.0"}}})})
        cases = [(folder, self.databases["hostile"], options, None, (), ()) for folder in (hostile, aliased) for options in (ADVISORIES_ON, ADVISORIES_OFF)]
        cases += [(folder, self.databases["fresh"], ADVISORIES_ON, None, (), ()) for folder in write_lockfile_cases(self.work / "cases")]
        expected = self.assert_same_as_main(cases)
        self.assertTrue(any("error" in answer for answer in expected))
        self.assertTrue(any("\ufffd" in f["evidence"] for answer in expected for f in answer.get("findings", [])))

    def test_every_folder_mains_dependency_tests_build_is_audited_as_main(self):
        (self.work / "main").mkdir()
        folders = main_test_folders(str(self.work / "main"))
        self.assertGreater(len(folders), 30)
        cases = [(folder, self.databases[database], options, None, (), STAND_IN_EXTERNAL)
                 for folder in folders for database, options in (("fresh", ADVISORIES_ON), ("stale", ADVISORIES_OFF), ("fresh", EXTERNAL))]
        self.assert_same_as_main(cases)


if __name__ == "__main__":
    unittest.main()
