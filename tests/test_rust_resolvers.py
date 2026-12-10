"""saw-detect reads manifests and lockfiles exactly as main's resolvers do: the same packages in the
same order from each file, the same exception where main raises, the same bundled packages, and the
same ecosystems left without a lockfile. The folders are every one main's own resolver tests build,
and broken and hostile variants of each format."""
import io
import json
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from stayawake.bots.security.dependencies.markers import unaudited_ecosystems
from stayawake.bots.security.dependencies.resolvers import RESOLVERS, NpmResolver
from stayawake.bots.security.dependencies.resolvers import npm as npm_resolver_module
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from tests.support.lockfile_cases import DEEP_JSON_LOCKFILE, write_lockfile_cases
from tests.support.older_pythons import (DECODING_TOO_DEEP_FOR_PYTHON_3_11, decoding_as_deep_as_python_3_12,
                                         worded_as_this_python_words_it)
from tests.support.rust_probe import ProbeCase
from tests.test_rust_versions import wire

MAX_LOCKFILE_BYTES = 32_000_000
MAIN_TEST_MODULES = ("test_dependency_resolvers", "test_ecosystem_resolvers", "test_pypi_resolver")


def raised(error: Exception) -> list:
    return [type(error).__name__, str(error)]


def snapshot(target) -> dict:
    """Describe a folder as the probe reads it: its files and each one's bytes as a lockfile reader
    reads them. Takes main's target. Returns the request's fields."""
    files = list(target.iter_files())
    reads = {rel: target.read_bytes(rel, limit=MAX_LOCKFILE_BYTES) for rel in files}
    return {"files": files, "bytes": {rel: {str(MAX_LOCKFILE_BYTES): raw.hex()} for rel, raw in reads.items() if raw is not None},
            "texts": {rel: target.read_text(rel) for rel, raw in reads.items() if raw is None}}


def main_answer(target, resolved: list) -> dict:
    """Run every one of main's resolvers over a folder. Takes the target and the ecosystems counted as
    resolved. Returns the answer in the probe's form."""
    read = []
    for resolver in RESOLVERS:
        try:
            found = [[d.purl.type, wire(d.purl.name), wire(d.purl.version), d.source_path] for d in resolver.resolve(target)]
        except Exception as error:  # noqa: BLE001 - the exception is the answer
            read.append({"ecosystem": resolver.ecosystem, "error": raised(error)})
            continue
        read.append({"ecosystem": resolver.ecosystem, "found": found})
    try:
        bundled = [[rel, wire(name), wire(version), sorted((wire(n) for n in names), key=lambda n: json.dumps(n, ensure_ascii=False, separators=(",", ":")))]
                   for rel, name, version, names in NpmResolver().bundled(target)]
    except Exception as error:  # noqa: BLE001 - the exception is the answer
        bundled = {"error": raised(error)}
    unaudited = [list(pair) for pair in unaudited_ecosystems(target.iter_files(), set(resolved), RESOLVERS).items()]
    return {"resolvers": read, "bundled": bundled, "unaudited": unaudited}


def as_main_words_it_here(answer: dict) -> dict:
    """Drop the lockfile path the probe adds to an error, which main's exception does not carry, and
    word the error as the running Python words it. Takes the probe's answer. Returns it reworded."""
    for read in answer["resolvers"]:
        if "error" in read:
            read["error"] = worded_as_this_python_words_it(read["error"][:2])
    if isinstance(answer["bundled"], dict):
        answer["bundled"]["error"] = worded_as_this_python_words_it(answer["bundled"]["error"][:2])
    return answer


class _RecordingTarget(LocalRepoTarget):
    roots: list = []

    def __init__(self, root, *args, **kwargs):
        _RecordingTarget.roots.append(root)
        super().__init__(root, *args, **kwargs)


def run_main_resolver_tests(scratch: str) -> list:
    """Run main's own resolver tests with their folders written under a scratch folder, recording each
    folder they scan. Takes the scratch folder. Returns the folders."""
    import importlib

    _RecordingTarget.roots = []
    modules = [importlib.import_module(f"tests.bots.security.{name}") for name in MAIN_TEST_MODULES]
    with mock.patch.object(tempfile, "tempdir", scratch):
        patches = [mock.patch.object(module, "LocalRepoTarget", _RecordingTarget) for module in modules]
        for patch in patches:
            patch.start()
        try:
            suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromModule(module) for module in modules)
            outcome = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
        finally:
            for patch in patches:
                patch.stop()
    if not outcome.wasSuccessful():
        raise AssertionError("main's resolver tests fail on their own")
    return list(dict.fromkeys(_RecordingTarget.roots))


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class LockfilesReadAsMainReadsThem(ProbeCase):

    def main_reads(self, folder, resolved) -> dict:
        """Read a folder with main as 3.12 and later read it. Once Python 3.11's JSON decoder is seen to
        raise on the deep JSON lockfile, the folder is read again with main's JSON decoding alone given
        the room later Pythons decode in; the YAML and every other reader keep the limit they have on
        every Python, so a deep pnpm lockfile still raises where 3.12 and later raise, whichever file
        the folder lists first. Takes the folder and the ecosystems counted as resolved. Returns main's
        answer."""
        answer = main_answer(LocalRepoTarget(folder, "t", ScanOptions()), list(resolved))
        if sys.version_info[:2] == (3, 11) and (folder / DEEP_JSON_LOCKFILE).is_file():
            npm = next(read for read in answer["resolvers"] if read["ecosystem"] == "npm")
            if npm.get("error") == DECODING_TOO_DEEP_FOR_PYTHON_3_11:
                decode_with_room = decoding_as_deep_as_python_3_12(npm_resolver_module.load_jsonc)
                with mock.patch.object(npm_resolver_module, "load_jsonc", decode_with_room):
                    answer = main_answer(LocalRepoTarget(folder, "t", ScanOptions()), list(resolved))
        return answer

    def assert_same_as_main(self, folders: list, resolved_sets=((),)):
        requests, expected, named = [], [], []
        for folder in folders:
            for resolved in resolved_sets:
                target = LocalRepoTarget(folder, "t", ScanOptions())
                requests.append({"kind": "resolvers", "resolved": list(resolved), **snapshot(target)})
                expected.append(self.main_reads(folder, resolved))
                named.append((folder.name, resolved))
        answers = [as_main_words_it_here(answer) for answer in self.probe(requests)]
        differing = [(name, json.dumps(mine)[:600], json.dumps(main)[:600]) for name, mine, main in zip(named, answers, expected)
                     if mine != main]
        self.assertEqual(differing[:3], [], f"{len(differing)} of {len(requests)} folders read differently")
        return expected

    def test_every_folder_mains_resolver_tests_build_reads_as_main(self):
        folders = run_main_resolver_tests(str(self.work))
        self.assertGreater(len(folders), 30)
        self.assert_same_as_main(folders)

    def test_broken_and_hostile_lockfiles_read_or_raise_as_main(self):
        folders = write_lockfile_cases(self.work / "cases")
        self.assert_same_as_main(folders, resolved_sets=((), ("npm", "pypi"), ("cargo", "golang", "gem", "maven")))

    def test_bundled_names_in_two_orders_are_the_same_findings_as_main(self):
        locks = {"one-order": "packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [x, y, z]\n",
                 "another-order": ("packages:\n  /pkg-n@1.0.0:\n    bundledDependencies: [z, x]\n"
                                   "  pkg-n@1.0.0:\n    bundledDependencies: [y, x, z]\n")}
        folders = []
        for name, lock in locks.items():
            (self.work / name).mkdir()
            (self.work / name / "pnpm-lock.yaml").write_text(lock)
            folders.append(self.work / name)
        main_sets = [{(name, version): names for _rel, name, version, names in NpmResolver().bundled(LocalRepoTarget(folder, "t", ScanOptions()))}
                     for folder in folders]
        self.assertEqual(main_sets[0], main_sets[1])
        first, second = self.assert_same_as_main(folders)
        self.assertEqual(first["bundled"], second["bundled"])

    def test_each_case_file_alone_reads_as_main(self):
        cases = write_lockfile_cases(self.work / "cases")
        alone = []
        for folder in cases:
            for path in sorted(p for p in folder.rglob("*") if p.is_file()):
                single = self.work / "alone" / folder.name / str(len(alone))
                (single / path.relative_to(folder)).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, single / path.relative_to(folder))
                alone.append(single)
        expected = self.assert_same_as_main(alone)
        raised_by = {read["error"][0] for answer in expected for read in answer["resolvers"] if "error" in read}
        self.assertTrue({"TypeError", "ValueError", "RecursionError"} <= raised_by, raised_by)
        deep = [folder for folder in alone if (folder / DEEP_JSON_LOCKFILE).is_file()]
        self.assertEqual(len(deep), 1)
        npm = main_answer(LocalRepoTarget(deep[0], "t", ScanOptions()), [])["resolvers"][0]
        self.assertEqual(npm.get("error"), DECODING_TOO_DEEP_FOR_PYTHON_3_11 if sys.version_info[:2] == (3, 11) else None)


if __name__ == "__main__":
    unittest.main()
