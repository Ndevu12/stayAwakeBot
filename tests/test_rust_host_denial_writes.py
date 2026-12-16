"""saw-platform sets and clears the immutable flag by main's decision and main's exact command, and
reads the mount table, privilege and the places a denial goes as main does. Root-only commands are
compared on what would run, never run as root."""
import os
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.harden import remove_kit
from stayawake.utils import hostdenial, pathsafe
from tests.support.rust_probe import ProbeCase

SCRIPTS = [[[0, ""], [0, "----i--------- x\n"]], [[0, ""], [0, "-------------- x\n"]], [[1, ""]], [[None, ""]],
           [[0, ""], [1, ""]], [[0, ""], [0, "----i--- x\n"]]]
MOUNT_TABLE = (b"22 1 0:21 / / rw - ext4 /dev/root rw\n36 22 0:31 / /mnt/with\\040space rw - tmpfs t rw\n"
               b"37 22 0:32 / /back\\134slash\\011tab\\012line rw\n38 22 0:33 / /not\\08 rw\nshort line\n\n"
               b"39 22 0:34 / /raw\xff\\377 rw\n")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows denials are apart")
class HostDenialWritesMatchMain(ProbeCase):
    package = "saw-platform"
    example = "held_folders_probe"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="host-denial-writes-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        (self.work / "folder").mkdir()
        (self.work / "file").write_text("x")
        os.symlink(self.work / "folder", self.work / "link")

    def _main_scripted(self, change: str, path: Path, script: list) -> list:
        asked, answers = [], list(script)

        def run(argv, **_kwargs):
            asked.append(list(argv))
            code, stdout = answers.pop(0)
            return types.SimpleNamespace(returncode=code, stdout=stdout)
        with mock.patch.object(hostdenial.subprocess, "run", side_effect=run):
            return [getattr(hostdenial, change)(path), asked]

    @unittest.skipUnless(sys.platform == "linux", "chattr is Linux's")
    def test_each_scripted_chattr_and_lsattr_decides_as_main_with_main_s_command(self):
        for change in ("set_immutable", "clear_immutable"):
            for name in ("folder", "file", "link", "missing"):
                for script in SCRIPTS:
                    with self.subTest(change=change, name=name, script=script):
                        path = self.work / name
                        rust = self.probe([{"action": change, "path": str(path), "answers": script}])[0]
                        self.assertEqual(rust, self._main_scripted(change, path, script))

    def test_a_real_change_without_root_answers_as_main(self):
        if os.geteuid() == 0:
            self.skipTest("never changes the flag as root")
        for change in ("set_immutable", "clear_immutable"):
            for name in ("folder", "file", "link"):
                with self.subTest(change=change, name=name):
                    main_path, rust_path = self.work / f"{name}-main", self.work / f"{name}-rust"
                    for copy in (main_path, rust_path):
                        if name == "folder":
                            copy.mkdir(exist_ok=True)
                        elif name == "file":
                            copy.write_text("x")
                        elif not copy.is_symlink():
                            os.symlink(self.work / "folder", copy)
                    main = getattr(hostdenial, change)(main_path)
                    rust = self.probe([{"action": change, "path": str(rust_path)}])[0][0]
                    self.assertEqual((rust, hostdenial.immutable(rust_path)), (main, hostdenial.immutable(main_path)))

    def test_privilege_and_the_places_a_denial_goes_read_as_main_reads_them(self):
        closed = self.work / "closed"
        closed.mkdir()
        closed.chmod(0o555)
        self.addCleanup(closed.chmod, 0o755)
        paths = [self.work / "folder", self.work / "file", self.work / "link", self.work / "missing",
                 self.work / "folder" / "a" / "b", closed / "a", self.work / "file" / "a", Path("/"), Path("/usr"),
                 Path("relative/missing"), Path(".")]
        if os.path.islink("/var") or os.path.islink("/bin"):
            paths.append(Path("/var") if os.path.islink("/var") else Path("/bin"))
        requests = [{"action": action, "path": str(path)} for path in paths for action in ("trusted_ancestor", "can_write_into")]
        main = [answer for path in paths for answer in (pathsafe.trusted_ancestor(path), hostdenial.can_write_into(path))]
        self.assertEqual(self.probe(requests), main)
        self.assertEqual(self.probe([{"action": "privileged"}])[0], [hostdenial.privileged(), hostdenial.lock_needs_privilege()])

    def test_the_mount_table_reads_as_main_reads_it(self):
        table = self.work / "mountinfo"
        table.write_bytes(MOUNT_TABLE)
        with mock.patch.object(remove_kit, "_MOUNT_TABLE", str(table)), mock.patch.object(remove_kit.sys, "platform", "linux"):
            main = sorted(list(os.fsencode(point)) for point in remove_kit._mount_points())
        self.assertEqual(self.probe([{"action": "mount_points", "table": list(MOUNT_TABLE)}])[0], main)
        here = sorted(list(os.fsencode(point)) for point in remove_kit._mount_points())
        self.assertEqual(self.probe([{"action": "mount_points"}])[0], here)

    def test_a_byte_of_a_name_main_reads_as_a_break_stays_in_the_name(self):
        line = "40 22 0:34 / /mnt/à rw\n".encode()
        table = self.work / "mountinfo"
        table.write_bytes(line)
        with mock.patch.object(remove_kit, "_MOUNT_TABLE", str(table)), mock.patch.object(remove_kit.sys, "platform", "linux"):
            self.assertEqual(remove_kit._mount_points(), frozenset({"/mnt/\udcc3"}))
        self.assertEqual(self.probe([{"action": "mount_points", "table": list(line)}])[0], [list("/mnt/à".encode())])


if __name__ == "__main__":
    unittest.main()
