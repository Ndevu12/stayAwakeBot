"""saw-platform holds folders and hands entries to accounts exactly as main's folders do on macOS and
Linux: the same answers on the same folders, and the same tree left behind."""
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from tests.support.rust_probe import ProbeCase

if os.name == "posix":
    from stayawake.utils import folders_posix


def _scene(root: Path) -> None:
    (root / "kit" / "deep" / "inner").mkdir(parents=True)
    (root / "kit" / "deep" / "inner" / "file").write_text("x")
    (root / "kit" / "loose").write_text("loose")
    (root / "kit" / "mounted").mkdir()
    (root / "kit" / "mounted" / "kept").write_text("kept")
    (root / "outside").mkdir()
    (root / "outside" / "kept").write_text("kept")
    os.symlink(root / "outside", root / "kit" / "deep" / "to-outside")
    os.symlink(root / "kit", root / "link")
    os.mkfifo(root / "kit" / "pipe")
    os.chmod(root / "kit" / "deep" / "inner", 0o500)


def _tree(root: Path) -> list:
    entries = []
    for here, folders, files in os.walk(root):
        for name in sorted(folders + files):
            found = os.lstat(Path(here) / name)
            entries.append((str((Path(here) / name).relative_to(root)), stat.S_IFMT(found.st_mode),
                            stat.S_IMODE(found.st_mode), found.st_uid))
    return sorted(entries)


def _writable(root: Path) -> None:
    for here, _folders, _files in os.walk(root):
        os.chmod(here, 0o700)


def _held_or_failed(path: Path):
    try:
        folders_posix.hold(path).close()
    except OSError:
        return "failed"
    return []


def _outcome(call):
    try:
        value = call()
    except (OSError, NotImplementedError):
        return "failed"
    return ["done", value]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows holds folders apart")
class HeldFoldersMatchMain(ProbeCase):
    package = "saw-platform"
    example = "held_folders_probe"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="held-folders-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.addCleanup(_writable, self.work)

    def _main_held(self, kit: Path, ops: list) -> list:
        answers = []
        with folders_posix.hold(kit) as held:
            for op in ops:
                name, args = op[0], op[1:]
                if name == "names":
                    answers.append(_outcome(lambda: [list(os.fsencode(n)) for n in held.names()]))
                elif name == "read_regular":
                    answers.append(_outcome(lambda: None if (r := held.read_regular(*args)) is None else list(r)))
                elif name == "remove_on_one_device":
                    entry, device, mounts, where = args
                    answers.append(held.remove_on_one_device(entry, held.device() if device is None else device,
                                                             frozenset(mounts), where))
                elif name in ("is_at", "settle_at"):
                    answers.append(getattr(held, name)(Path(args[0])))
                elif name == "remove_at":
                    answers.append(_outcome(lambda: held.remove_at(Path(args[0]))))
                elif name == "make_writable":
                    answers.append(held.make_writable())
                else:
                    answers.append(_outcome(getattr(held, name)))
        return answers

    def test_a_held_folder_answers_as_main_s_on_the_same_folder(self):
        _scene(self.work)
        kit = self.work / "kit"
        ops = [["owned_by"], ["device"], ["names"], ["names"], ["is_at", str(kit)], ["is_at", str(self.work / "link")],
               ["settle_at", str(self.work / "outside")], ["read_regular", "loose", 3], ["read_regular", "loose", 100],
               ["read_regular", "deep", 10], ["read_regular", "pipe", 10], ["read_regular", "missing", 10]]
        rust = self.probe([{"action": "held", "path": str(kit), "ops": ops}])[0]
        self.assertEqual(rust, self._main_held(kit, ops))
        for path in (self.work / "link", self.work / "kit" / "loose", self.work / "missing"):
            with self.subTest(path=path):
                self.assertEqual(self.probe([{"action": "held", "path": str(path), "ops": []}])[0], _held_or_failed(path))

    def test_removal_on_one_device_leaves_what_main_leaves(self):
        cases = {"everything": ("", [["make_writable"], ["remove_on_one_device", "kit", None, [], "{root}"]]),
                 "a mount point": ("", [["remove_on_one_device", "kit", None, ["{root}/kit/mounted"], "{root}"]]),
                 "another device": ("", [["remove_on_one_device", "kit", 1 << 40, [], "{root}"]]),
                 "an entry already gone": ("", [["remove_on_one_device", "gone", None, [], "{root}"]]),
                 "the folder itself": ("kit/mounted", [["remove_on_one_device", "kept", None, [], "{root}/kit/mounted"],
                                                       ["remove_at", "{root}/kit/mounted"],
                                                       ["is_at", "{root}/kit/mounted"], ["names"]])}
        for label, (held, ops) in cases.items():
            with self.subTest(label):
                trees = {}
                answers = {}
                for side in ("main", "rust"):
                    root = self.work / f"{label}-{side}"
                    root.mkdir()
                    _scene(root)
                    filled = [[str(a).replace("{root}", str(root)) if isinstance(a, str) else
                               [m.replace("{root}", str(root)) for m in a] if isinstance(a, list) else a for a in op]
                              for op in ops]
                    answers[side] = (self._main_held(root / held, filled) if side == "main" else
                                     self.probe([{"action": "held", "path": str(root / held), "ops": filled}])[0])
                    trees[side] = _tree(root)
                self.assertEqual(answers["rust"], answers["main"])
                self.assertEqual(trees["rust"], trees["main"])

    def test_owners_and_modes_change_as_main_s_on_the_entry_itself(self):
        me = os.geteuid()
        steps = [("owner_of", "kit", None), ("owner_of", "link", None), ("owner_of", "missing", None),
                 ("close_to_writes", "kit", None), ("reachable_by", "kit", me), ("open_to_its_owner", "kit", None),
                 ("reachable_by", "kit", me), ("reachable_by", "kit", me + 1), ("reachable_by", "link", me),
                 ("close_to_writes", "link", None), ("give_to", "kit", me), ("give_to", "link", me),
                 ("hold_entry", "kit", True), ("hold_entry", "kit/loose", False), ("hold_entry", "link", True),
                 ("hold_entry", "kit/pipe", False)]
        if me != 0:
            steps += [("give_to_root", "kit", None), ("give_to", "kit", 0)]
        roots = {side: self.work / side for side in ("main", "rust")}
        for root in roots.values():
            root.mkdir()
            _scene(root)
        for action, name, owner in steps:
            with self.subTest(action=action, name=name):
                target = roots["main"] / name
                if action == "reachable_by":
                    main = folders_posix.reachable_by(target, owner)
                elif action == "hold_entry":
                    main = _outcome(lambda: os.close(folders_posix.hold_entry(target, folder=owner)))
                else:
                    main = _outcome(lambda: getattr(folders_posix, action)(target, *([] if owner is None else [owner])))
                request = {"action": action, "path": str(roots["rust"] / name), "owner": owner, "is_folder": owner}
                self.assertEqual(self.probe([request])[0], main)
                self.assertEqual(_tree(roots["rust"]), _tree(roots["main"]))


if __name__ == "__main__":
    unittest.main()
