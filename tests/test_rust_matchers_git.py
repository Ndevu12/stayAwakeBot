"""saw-detect grades what git runs for a repository exactly as main does: its configured commands, its hooks
and the configuration files it pulls in."""
import os
import shutil
import unittest
from unittest import mock

from stayawake.bots.security import hookscript
from stayawake.bots.security.matchers import REGISTRY, content, git_exec_surface
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets.base import ScanOptions, Target
from tests.support.git_exec_cases import surface_request, write_git_exec_case
from tests.support.matcher_findings import stand_in_analysis, written
from tests.support.rust_probe import ProbeCase

_NAME = "git-exec-surface"


def _main_run(target: Target, surface, home, exec_sink: bool) -> dict:
    """Run main's matcher over a surface. Takes the target, the surface main's reader would give, the home folder
    and the exec-sink answer. Returns its findings in the probe's form and what it could not read."""
    signatures = load_signatures()
    sink = lambda _text: exec_sink  # noqa: E731
    with mock.patch.object(git_exec_surface, "read_exec_surface", lambda _root: surface), \
            mock.patch.object(hookscript, "claims_ours", lambda text: "STAND-IN SAW HOOK" in text), \
            mock.patch.object(hookscript, "is_pristine", lambda text: "STAND-IN UNALTERED" in text), \
            mock.patch.object(git_exec_surface, "analyze_file", stand_in_analysis), \
            mock.patch.object(content, "_has_exec_sink_beyond_decoding", sink), \
            mock.patch.dict(content.CORROBORATORS, {"exec-sink": sink}), \
            mock.patch.dict(os.environ, {"HOME": str(home)}):
        found = REGISTRY[_NAME].scan(target, signatures[_NAME], all_signatures=every_signature(signatures))
    return {"findings": written(found), "unread": list(target.read_errors)}


def _request(target: Target, surface, home, exec_sink: bool) -> dict:
    git_exec = {"root": str(target.root), "max_file_bytes": target.opts.max_file_bytes, "home": str(home),
                "surface": None if surface is None else surface_request(surface)}
    return {"kind": "scan", "matcher": _NAME, "exec_sink": exec_sink, "ephemeral_runner": False, "files": [], "texts": {},
            "git_exec": git_exec}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class GitExecSurfaceMatchesMain(ProbeCase):

    def setUp(self):
        super().setUp()
        self.repo, self.surface = write_git_exec_case(self.work)
        self.home = self.work / "home"

    def test_each_command_hook_and_include_is_graded_as_main_grades_it(self):
        target = Target(self.repo, "repo", ScanOptions(max_file_bytes=4096))
        for exec_sink in (False, True):
            with self.subTest(exec_sink=exec_sink):
                main = _main_run(target, self.surface, self.home, exec_sink)
                target.read_errors.clear()
                self.assertEqual(self.probe([_request(target, self.surface, self.home, exec_sink)]), [main])
                tiers = {finding["signature_id"] for finding in main["findings"]}
                self.assertEqual(tiers, {"git-exec-payload", "git-exec-suspicious", "git-exec-runs"})

    def test_a_folder_that_is_not_a_whole_repository_finds_nothing(self):
        target = Target(self.repo, "repo", ScanOptions())
        self.assertEqual(_main_run(target, None, self.home, False), {"findings": [], "unread": []})
        self.assertEqual(self.probe([_request(target, None, self.home, False)]), [{"findings": [], "unread": []}])
        within = Target(self.repo, "repo", ScanOptions(), within="scripts")
        self.assertEqual(_main_run(within, self.surface, self.home, False), {"findings": [], "unread": []})


if __name__ == "__main__":
    unittest.main()
