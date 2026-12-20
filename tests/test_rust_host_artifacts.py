"""saw-domains finds the files a worm wave stages on a developer host as main does: on the same
prepared home folders, the same findings with the same wording, with and without a content scan,
and the same global module folders on each system's prefix rules."""
import builtins
import json
import os
import shutil
import socket
import getpass
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import verify
from stayawake.bots.security.hygiene import document, host_artifacts, outcome, staging_kit
from stayawake.utils import hostdenial
from stayawake.utils.json_documents import versioned
from tests.support.rust_probe import built_example

HOST, USER = "probe-host.example", "probe-user"
POSIX_INSTALL_PREFIXES = (Path("/usr/local"), Path("/usr"), Path("/opt/homebrew"), Path("/opt/local"))
DECLARED = ("PREFIX", "NODE_PREFIX", "npm_config_prefix", "LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramW6432")


def _held_by_us(location) -> bool:
    return Path(f"{location}.controlled").exists()


def _holds_a_kit(folder) -> bool:
    if not os.path.isdir(folder) or os.path.islink(folder):
        return False
    if (Path(folder) / "kit-unreadable").exists():
        raise OSError("unreadable kit")
    return (Path(folder) / "kit-manifest").is_file()


def _verify_dir(folder):
    held = Path(folder) / "scan.json"
    verdict = json.loads(held.read_text()) if held.exists() else {"files": 1, "scanned_clean": True}
    if "raises" in verdict:
        raise getattr(builtins, verdict["raises"])("the scan stopped")
    markers = verdict.get("markers", [])
    return types.SimpleNamespace(files=verdict.get("files", 0), markers=markers, has_markers=bool(markers),
                                 scanned_clean=verdict.get("scanned_clean", False),
                                 too_large=verdict.get("too_large", False), partial=verdict.get("partial", False),
                                 unread=verdict.get("unread", []))


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows prefix rules run below")
class TheHostArtifactsCheckMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-domains", "host_artifacts_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="host-artifacts-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home, self.temp, self.work = self.root / "home", self.root / "temp", self.root / "work"
        for folder in (self.home, self.temp, self.work):
            folder.mkdir()
        self.environment = {}
        self.host = HOST
        self.shared_temp = self.root / "shared-tmp"
        self.shared_temp.mkdir()
        self.install_prefixes = [self.root / "prefixes" / root.name for root in POSIX_INSTALL_PREFIXES]

    def _sandboxed_temp_dirs(self, real_temp_dirs):
        """Run main's temp folder listing with the shared /tmp moved into the sandbox."""
        return lambda: [self.shared_temp if folder == Path("/tmp") else folder for folder in real_temp_dirs()]

    def _sandboxed_prefix_roots(self, real_prefix_roots):
        """Run main's prefix listing with its fixed POSIX install prefixes moved into the sandbox."""
        def roots():
            found = real_prefix_roots()
            fixed = len(POSIX_INSTALL_PREFIXES)
            if tuple(found[-fixed:]) == POSIX_INSTALL_PREFIXES:
                return found[:-fixed] + self.install_prefixes
            return found
        return roots

    def _main(self, verify_contents: bool, action: str, windows: bool):
        environment = {key: value for key, value in os.environ.items() if key not in DECLARED}
        environment.update(self.environment, HOME=str(self.home))
        before, kept_temp = os.getcwd(), tempfile.tempdir
        os.chdir(self.work)
        tempfile.tempdir = str(self.temp)
        try:
            with mock.patch.dict(os.environ, environment, clear=True), \
                 mock.patch.object(socket, "gethostname", return_value=self.host), \
                 mock.patch.object(getpass, "getuser", return_value=USER), \
                 mock.patch.object(hostdenial, "held_by_us", _held_by_us), \
                 mock.patch.object(staging_kit, "holds_a_kit", _holds_a_kit), \
                 mock.patch.object(verify, "verify_dir", _verify_dir), \
                 mock.patch.object(host_artifacts, "_temp_dirs", self._sandboxed_temp_dirs(host_artifacts._temp_dirs)), \
                 mock.patch.object(host_artifacts, "_npm_prefix_roots", self._sandboxed_prefix_roots(host_artifacts._npm_prefix_roots)), \
                 mock.patch.object(sys, "platform", "win32" if windows else sys.platform):
                if action == "global_folders":
                    return [str(folder) for folder in host_artifacts._global_folders()]
                if action == "document":
                    ran = outcome.run_probe("host drop-files", lambda: host_artifacts.check_host_artifacts(verify=verify_contents),
                                            certifies_surface=True)
                    with mock.patch.object(document, "live_process_scope_note", return_value=""):
                        return json.dumps(versioned("audit", document.as_document([ran])), indent=2)
                return [{key: value for key, value in finding.to_dict().items() if key not in ("command", "reference")}
                        for finding in host_artifacts.check_host_artifacts(verify=verify_contents)]
        finally:
            os.chdir(before)
            tempfile.tempdir = kept_temp

    def compare(self, verify_contents: bool = False, action: str = "check", windows: bool = False) -> list:
        """Run main's check and the probe on the prepared host and compare. Takes whether to scan, what to
        ask and whether Windows' prefix rules apply. Returns the probe's answer."""
        main = self._main(verify_contents, action, windows)
        case = {"action": action, "home_bytes": os.fsencode(self.home).hex(), "temp_folder_bytes": os.fsencode(self.temp).hex(),
                "shared_temp_folder_bytes": os.fsencode(self.shared_temp).hex(),
                "posix_install_prefixes_bytes": [os.fsencode(prefix).hex() for prefix in self.install_prefixes],
                "working_folder_bytes": os.fsencode(self.work).hex(),
                "host_name_bytes": os.fsencode(self.host).hex(), "user_name": USER, "windows": windows, "verify": verify_contents,
                "environment": {key: value for key, value in self.environment.items()}}
        rust = json.loads(subprocess.run([str(self.tool)], input=json.dumps(case), capture_output=True, text=True,
                                         check=True).stdout)
        self.assertEqual(main, rust, case)
        return rust

    def both(self) -> list:
        """Compare with and without a content scan. Returns the ids the scan gave."""
        self.compare(False)
        return [finding["id"] for finding in self.compare(True)]

    def folder(self, relative: str, scan: dict | None = None) -> Path:
        made = self.root / relative
        made.mkdir(parents=True, exist_ok=True)
        if scan is not None:
            (made / "scan.json").write_text(json.dumps(scan))
        return made

    def test_a_clean_home_finds_nothing_of_its_own(self):
        self.both()

    def test_a_lone_global_folder_is_weak_and_its_scan_grades_it(self):
        for scan in (None, {"too_large": True}, {"partial": True, "unread": ["a link"]}, {"partial": True}, {},
                     {"raises": "MemoryError"}, {"markers": ["m1", "m2"], "files": 4}):
            with self.subTest(scan=scan):
                shutil.rmtree(self.home / ".node_modules", ignore_errors=True)
                self.folder("home/.node_modules", scan)
                self.both()

    def test_two_places_of_one_toolchain_are_staging_and_the_scan_keeps_or_raises_it(self):
        for scan in (None, {"partial": True}, {"raises": "OSError"}, {"markers": ["m"], "files": 2}):
            with self.subTest(scan=scan):
                self.folder("home/.node_modules")
                shutil.rmtree(self.home / ".node_libraries", ignore_errors=True)
                self.folder("home/.node_libraries", scan)
                self.both()

    def test_a_second_toolchain_or_a_specific_indicator_is_active(self):
        self.folder("home/.node_modules")
        (self.temp / "get-pip.py").write_text("x")
        self.both()
        (self.temp / "get-pip.py").unlink()
        (self.home / f"probe-host${USER}.tgz").write_text("x")
        self.both()

    def test_a_host_name_that_is_not_utf8_names_the_archive_by_its_bytes(self):
        self.host = os.fsdecode(b"box\xff\xfe.example")
        (self.home / os.fsdecode(b"box\xff\xfe$probe-user.tgz")).write_text("x")
        self.assertEqual(self.both(), ["host-drop-artifacts"])
        self.host = os.fsdecode(b"box\xff.example")
        self.assertEqual(self.both(), [])
        self.host = os.fsdecode(b"\xc3.example")
        (self.home / os.fsdecode(b"\xc3\xa9$probe-user.tgz")).write_text("x")
        self.assertEqual(self.both(), [])

    def test_a_place_whose_name_is_not_utf8_keeps_its_bytes_in_the_document(self):
        self.temp = self.root / os.fsdecode(b"temp\xff")
        self.temp.mkdir()
        self.folder("home/.node_modules")
        (self.temp / "get-pip.py").write_text("x")
        self.folder(os.fsdecode(b"temp\xff/.npm"), {"raises": "OSError"})
        self.assertEqual(self.both(), ["host-drop-artifacts"])
        named = os.fsdecode(b"temp\xff/.npm")
        self.assertIn(named, self.compare(True)[0]["detail"])
        self.assertIn("/.npm could not complete", self.compare(True, action="document"))
        (self.temp / ".npm").chmod(0)
        self.addCleanup((self.temp / ".npm").chmod, 0o755)
        self.assertIn(named, "".join(found["detail"] for found in self.compare(True)))
        self.compare(True, action="document")

    def test_a_staged_secret_scanner_and_a_sideloaded_python_are_specific(self):
        self.folder("home/.cache/trufflehog")
        self.both()
        (self.root / "home/.cache/trufflehog/inner").write_text("x")
        (self.root / "home/.npm").mkdir()
        (self.root / "home/.npm/trufflehog").write_text("x")
        self.both()
        (self.root / "home/.npm/trufflehog").unlink()
        self.folder("local/Programs/Python3127")
        (self.root / "local/Programs/Python3127/python.ZIP").write_text("x")
        self.environment["LOCALAPPDATA"] = str(self.root / "local")
        self.both()

    def test_an_npm_cache_holding_only_its_own_bookkeeping_is_not_staged(self):
        self.folder("temp/.npm/_cacache")
        self.folder("home/.node_modules")
        self.both()
        self.folder("temp/.npm/left-here")
        self.both()

    def test_a_location_left_outside_a_control_keeps_its_grade(self):
        (self.home / ".node_libraries.controlled").write_text("")
        self.folder("home/.node_modules", {"partial": True})
        self.folder("temp/.npm/_cacache")
        self.both()

    def test_an_unreadable_place_is_reported_not_cleared(self):
        locked = self.folder("home/.node_modules")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        self.both()

    def test_a_staging_kit_in_place_left_or_held_aside_is_found(self):
        (self.folder("home/.node_modules") / "kit-manifest").write_text("{}")
        (self.folder("home/.node_libraries.saw-removing-1") / "kit-manifest").write_text("{}")
        (self.folder("home/.node_libraries.saw-held-2") / "kit-manifest").write_text("{}")
        self.both()
        (self.home / ".node_modules" / "kit-unreadable").write_text("")
        self.both()

    def test_a_declared_prefix_is_looked_in_only_when_absolute_and_normal(self):
        self.folder("prefix/lib/node")
        for declared in (str(self.root / "prefix"), str(self.root / "prefix") + "/", ".", " " + str(self.root / "prefix"),
                         str(self.root / "x/../prefix")):
            with self.subTest(declared=declared):
                self.environment = {"PREFIX": declared}
                self.both()
                self.compare(action="global_folders")

    def test_windows_prefix_roots_are_the_ones_main_names(self):
        """Windows' own path forms are not exercised here: this host's paths are POSIX."""
        self.environment = {"APPDATA": str(self.root / "roaming"), "ProgramFiles": str(self.root / "programs"),
                            "ProgramW6432": "", "LOCALAPPDATA": str(self.root / "local")}
        self.compare(action="global_folders", windows=True)


if __name__ == "__main__":
    unittest.main()
