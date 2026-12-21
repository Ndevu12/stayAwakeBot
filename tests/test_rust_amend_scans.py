"""The engine scans stored versions with the payload matchers alone, and the files a commit records
in a plain folder, the way main's `saw fix amend` scans them."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import version_scan
from stayawake.bots.security.pr.amend import _committed_scan
from stayawake.bots.security.remediation.oracle import payload_matchers
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets.base import ScanOptions
from stayawake.lib.git.pushed import Introduced
from tests.support import samples
from tests.support.rust_probe import built_example

FIXTURE_GIT = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
CLEAN_SOURCE = "export const two = 1 + 1;\n"


def lfs_pointer(fill: str) -> bytes:
    """Write a Git LFS pointer naming an object no repository keeps. Takes a hex digit. Returns it."""
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{fill * 64}\nsize 1234\n".encode()


def known_bad_manifest() -> bytes:
    """Write a manifest declaring a package the dependency signatures name as malicious. Returns it."""
    named = next(sig["known_bad"][0] for sig in load_signatures()["dependency-audit"] if sig.get("known_bad"))
    package, version = named.rsplit("@", 1)
    return json.dumps({"name": "app", "version": "1.0.0", "dependencies": {package: version}}).encode()


def finding_rows(findings) -> list:
    """List findings as signature, path and confidence, in the probe's order. Returns them."""
    return sorted(([f.signature_id, f.path, f.confidence] for f in findings), key=lambda row: json.dumps(row))


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AmendScansMatchMain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "amend_scans_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="amend-scans-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.home = self.work / "home"
        self.home.mkdir()
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *args: str, data: bytes | None = None) -> str:
        """Run git in the repository. Takes its arguments and its input. Returns its output."""
        env = {**os.environ, **FIXTURE_GIT, "HOME": str(self.home)}
        done = subprocess.run(["git", *args], cwd=self.repo, input=data, capture_output=True, check=True, env=env)
        return done.stdout.decode().strip()

    def stored(self, data: bytes) -> str:
        """Store a blob in the repository. Takes its bytes. Returns its id."""
        return self.git("hash-object", "-w", "--stdin", data=data)

    def commit(self, files: dict[str, str]) -> None:
        """Commit files in the repository. Takes each path's text."""
        for path, text in files.items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "files")

    def engine(self, versions: list[Introduced] = (), commit: str | None = None) -> dict:
        """Ask the engine's probe. Takes the versions and the commit. Returns its answer."""
        config = self.work / "saw.yml"
        config.write_text("{}\n")
        request = {"config": str(config), "repo": str(self.repo), "commit": commit,
                   "versions": [{"path": e.path, "oid": e.oid, "link": e.link, "executable": e.executable} for e in versions]}
        env = {**os.environ, "HOME": str(self.home)}
        answer = subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True, text=True,
                                check=True, cwd=self.work, env=env)
        return json.loads(answer.stdout)

    def mains_batches(self, versions: list[Introduced], signatures) -> list[dict]:
        """Scan versions as main's amend does. Takes them and the signatures. Returns each batch's scan."""
        scanned = []
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            for batch in version_scan.batches(list(versions)):
                found = version_scan.scan_batch(self.repo, str(self.repo), batch, [], signatures, [], ScanOptions())
                self.assertEqual(found.in_part, set())
                rows = [[f.signature_id, f.path, f.confidence, batch.index(entry) if entry else None]
                        for f, entry in found.findings]
                scanned.append({"findings": sorted(rows, key=lambda row: json.dumps(row)),
                                "unread": sorted(found.unread), "outside_git": sorted(found.outside_git),
                                "runnable": sorted(found.runnable)})
        return scanned

    def mains_committed(self) -> dict | None:
        """Scan the files HEAD records as main's amend does. Returns the result in the probe's words."""
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            found = _committed_scan(self.repo, ScanOptions(), load_signatures(), [])
        if found is None:
            return None
        return {"error": found.error_besides_unchecked_merges, "findings": finding_rows(found.findings)}

    def version(self, path: str, data: bytes, executable: bool = False) -> Introduced:
        """Build one stored version. Takes its path, bytes and mode. Returns it."""
        return Introduced(path, self.stored(data), False, "", "new work", executable)

    def test_versions_read_as_main_reads_them_with_the_payload_matchers_alone(self):
        versions = [self.version("app/run.js", samples.loader_line().encode()),
                    self.version("app/run.js", CLEAN_SOURCE.encode()),
                    self.version("package.json", known_bad_manifest()),
                    self.version("bin/tool", lfs_pointer("a")),
                    self.version("data/model.bin", lfs_pointer("b")),
                    self.version("scripts/setup.sh", lfs_pointer("c"), executable=True),
                    self.version("big/notes.txt", b"plain words\n" * 200_000)]
        main = self.mains_batches(versions, payload_matchers(load_signatures()))
        self.assertEqual(main, self.engine(versions)["batches"])
        found = {(row[0], row[1]) for batch in main for row in batch["findings"]}
        self.assertIn("app/run.js", {path for _, path in found})
        self.assertNotIn("package.json", {path for _, path in found})
        self.assertEqual(main[0]["outside_git"], ["bin/tool", "data/model.bin", "scripts/setup.sh"])
        self.assertEqual(main[0]["runnable"], ["bin/tool", "scripts/setup.sh"])

    def test_the_manifest_only_the_whole_signature_set_flags_is_flagged_by_main_with_it(self):
        versions = [self.version("package.json", known_bad_manifest())]
        whole = self.mains_batches(versions, load_signatures())
        self.assertIn("package.json", {row[1] for row in whole[0]["findings"]})
        self.assertEqual(self.mains_batches(versions, payload_matchers(load_signatures())), self.engine(versions)["batches"])

    def test_a_payload_committed_and_cleaned_from_the_working_tree_is_found_in_the_commit(self):
        self.commit({"app/run.js": samples.loader_line(), "README.md": "words\n"})
        (self.repo / "app" / "run.js").write_text(CLEAN_SOURCE)
        main = self.mains_committed()
        self.assertEqual(main, self.engine(commit=self.git("rev-parse", "HEAD"))["committed"])
        self.assertIn("app/run.js", {row[1] for row in main["findings"]})

    def test_a_payload_only_in_the_working_tree_is_not_in_the_commit(self):
        self.commit({"app/run.js": CLEAN_SOURCE})
        (self.repo / "app" / "run.js").write_text(samples.loader_line())
        main = self.mains_committed()
        self.assertEqual(main, self.engine(commit=self.git("rev-parse", "HEAD"))["committed"])
        self.assertEqual(main["findings"], [])

    def test_a_commit_whose_files_cannot_be_written_out_gives_none(self):
        self.commit({"app/run.js": CLEAN_SOURCE})
        blob = self.git("rev-parse", "HEAD:app/run.js")
        (self.repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        self.assertIsNone(self.mains_committed())
        self.assertIsNone(self.engine(commit=self.git("rev-parse", "HEAD"))["committed"])

    def test_a_repository_with_no_commit_gives_none(self):
        self.assertIsNone(self.mains_committed())
        self.assertIsNone(self.engine(commit="")["committed"])


if __name__ == "__main__":
    unittest.main()
