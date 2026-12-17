"""The Rust `saw hook install` and `saw hook uninstall` print what main's print and leave the same files
behind: a fresh install, one with a config, one run twice, one over a hook that is not saw's in saw's
template folder and in the operator's, one naming repositories, an uninstall after an install and one
with nothing installed, each in text and, for install, in the `--json` document. Each side runs in a
home of its own. Paths are compared with that side's home written as <HOME>."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hook, hookscript
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import PREFIX, environment_for
from tests.support.rust_probe import built_program

_STAMP = re.compile(r"\d{8}T\d{6}")
_MTIME = re.compile(r'"mtime": [0-9.e+-]+')
_SHA256 = re.compile(r"\b[0-9a-f]{64}\b")


class HookCommandParity(GitSandbox):
    """Runs a `saw hook` command on main and on the Rust build, each in a home of its own, and compares
    what each printed and wrote."""
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.saw = built_program("saw-cli", "saw")

    def homes(self, name: str, prepare=None) -> tuple[Path, Path]:
        """Make main's home and the Rust home for a case, each with a runnable stand-in `saw`, and
        prepare both alike. Returns them."""
        made = []
        for side in ("main", "rust"):
            home = self.owned(self.root / f"{PREFIX}{side}-{name}")
            home.mkdir(parents=True)
            program = home / "bin" / "saw"
            program.parent.mkdir()
            program.write_text("#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
            if prepare:
                prepare(home)
            made.append(home)
        return made[0], made[1]

    def variables(self, home: Path) -> dict:
        return {**environment_for(home), "GIT_CONFIG_GLOBAL": str(home / ".gitconfig"),
                "PATH": f"{home / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"}

    def repositories(self, home: Path) -> None:
        """Make two repositories under ~/code, one with a push hook of its own, and an empty folder."""
        for name in ("a", "b"):
            self.git(home, "init", "-q", str(home / "code" / name))
        own = home / "code" / "b" / ".git" / "hooks" / "pre-push"
        own.write_text("#!/bin/sh\nexit 0\n")
        own.chmod(0o755)
        (home / "empty").mkdir()

    def git(self, home: Path, *args: str) -> None:
        subprocess.run(["git", *args], env={**os.environ, **self.variables(home)}, check=True, capture_output=True)

    def mains(self, home: Path, command: str, *args: str) -> tuple:
        """Run main's command in-process with the home's environment. Returns what it printed on each
        stream and its exit status."""
        program = str(home / "bin" / "saw")
        out, err = io.StringIO(), io.StringIO()
        config = args[args.index("-c") + 1] if "-c" in args else None
        paths = [arg for at, arg in enumerate(args) if not arg.startswith("-") and (at == 0 or args[at - 1] != "-c")]
        with mock.patch.dict(os.environ, self.variables(home)), contextlib.chdir(home), \
                mock.patch.object(hook, "_saw_executable", lambda: program), \
                mock.patch.object(hookscript, "saw_executable", lambda: program), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if command == "install":
                code = hook.install(config, no_stream=True, repositories=paths, standing_in=True,
                                    as_json="--json" in args)
            elif command == "repair":
                code = hook.repair(no_stream=True, as_json="--json" in args, standing_in=True)
            else:
                code = hook.uninstall(no_stream=True)
        return self.plain(home, out.getvalue()), self.plain(home, err.getvalue()), code

    def rusts(self, home: Path, command: str, *args: str) -> tuple:
        """Run the Rust command with the home's environment. Returns what it printed on each stream
        and its exit status."""
        variables = {**os.environ, **self.variables(home), "TMPDIR": str(self.root)}
        done = subprocess.run([str(self.saw), "hook", command, *args], cwd=home, env=variables,
                              capture_output=True, text=True)
        return self.plain(home, done.stdout), self.plain(home, done.stderr), done.returncode

    def plain(self, home: Path, text: str) -> str:
        """Write a side's home as <HOME> and every time stamp alike. Returns the text."""
        for written in sorted({str(home), os.path.realpath(home)}, key=len, reverse=True):
            text = text.replace(written, "<HOME>")
        return _MTIME.sub('"mtime": 0', _STAMP.sub("STAMP", text))

    def set_aside_names(self, home: Path) -> list[tuple[str, str]]:
        """Name each folder saw set a file aside in by the path the file came from, numbering a path
        set aside more than once in the order it was. Returns each folder's name with its new name,
        longest first."""
        folders = sorted((path.parent for path in home.rglob("origin.json")),
                         key=lambda folder: [int(part) if part.isdigit() else part
                                             for part in re.split(r"(\d+)$", folder.name)])
        names, seen = {}, {}
        for folder in folders:
            came_from = json.loads(folder.joinpath("origin.json").read_text())["path"]
            seen[came_from] = seen.get(came_from, 0) + 1
            names[folder.name] = f"SET-ASIDE({came_from}){'' if seen[came_from] == 1 else f' #{seen[came_from]}'}"
        return sorted(names.items(), key=lambda name: len(name[0]), reverse=True)

    def files(self, home: Path) -> dict:
        """List everything under a home: each path with its kind, mode and contents, a file's SHA-256
        named by the file it is of and each set-aside folder by the path it holds."""
        renamed = self.set_aside_names(home)

        def named(text: str) -> str:
            for name, new_name in renamed:
                text = text.replace(name, new_name)
            return self.plain(home, text)
        digests: dict[str, str] = {}
        for path in home.rglob("*"):
            if path.is_file() and not path.is_symlink():
                digest, shown = hashlib.sha256(path.read_bytes()).hexdigest(), named(str(path.relative_to(home)))
                digests[digest] = min(digests.get(digest, shown), shown)
        found = {}
        for path in sorted(home.rglob("*")):
            found_stat = path.lstat()
            kind = "link" if path.is_symlink() else "folder" if path.is_dir() else "file"
            body = (os.readlink(path) if kind == "link" else
                    path.read_bytes().decode("utf-8", "replace") if kind == "file" else "")
            body = _SHA256.sub(lambda digest: f"<SHA-256 OF {digests[digest[0]]}>" if digest[0] in digests else digest[0], named(body))
            found[named(str(path.relative_to(home)))] = (kind, oct(stat.S_IMODE(found_stat.st_mode)), body)
        return found

    def assert_same(self, main: Path, rust: Path, *steps) -> tuple:
        """Run each step on both sides and compare what each printed and wrote: a command with its
        arguments, or a change made to each home alike. Returns main's last output."""
        printed = None
        for step in steps:
            if callable(step):
                step(main)
                step(rust)
                continue
            command, *args = step
            printed = self.mains(main, command, *args)
            with self.subTest(command=command, args=args):
                self.assertEqual(self.rusts(rust, command, *args), printed)
        self.assertEqual(self.files(rust), self.files(main))
        return printed


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class HookInstallWritesWhatMainWrites(HookCommandParity):

    def test_a_fresh_install(self):
        out, _, code = self.assert_same(*self.homes("fresh"), ("install",))
        self.assertIn("scan-on-clone installed", out)
        self.assertEqual(code, 0)

    def test_a_fresh_install_as_json(self):
        out, err, _ = self.assert_same(*self.homes("fresh-json"), ("install", "--json"))
        self.assertIn('"changed": [', out)
        self.assertIn("scan-on-clone installed", err)

    def test_an_install_with_a_config(self):
        def prepare(home: Path) -> None:
            (home / "saw.yml").write_text("allowlist: []\n")
        out, _, _ = self.assert_same(*self.homes("config", prepare), ("install", "-c", "saw.yml"))
        self.assertIn("scanning with your config: <HOME>/saw.yml", out)

    def test_installing_twice(self):
        out, _, _ = self.assert_same(*self.homes("twice", self.repositories), ("install", "~/code"), ("install", "--json"))
        self.assertIn('"installed": true', out)

    def test_an_install_over_a_hook_in_saws_template_folder(self):
        def prepare(home: Path) -> None:
            hooks = home / ".config" / "saw" / "git-template" / "hooks"
            hooks.mkdir(parents=True)
            (hooks / "post-merge").write_text("#!/bin/sh\necho mine\n")
            (hooks / "post-merge").chmod(0o755)
            (hooks / "notes.txt").write_text("kept by hand\n")
        out, _, _ = self.assert_same(*self.homes("foreign-own", prepare), ("install",))
        self.assertIn("it was moved aside and kept", out)

    def test_an_install_over_a_hook_in_the_operators_template_folder(self):
        def prepare(home: Path) -> None:
            hooks = home / "my-template" / "hooks"
            hooks.mkdir(parents=True)
            (hooks / "post-checkout").write_text("#!/bin/sh\necho mine\n")
            (hooks / "post-checkout").chmod(0o700)
            self.git(home, "config", "--global", "init.templateDir", str(home / "my-template"))
        out, _, _ = self.assert_same(*self.homes("foreign-theirs", prepare), ("install",), ("uninstall",))
        self.assertIn("scan-on-clone uninstalled", out)

    def test_an_install_naming_repositories(self):
        out, _, code = self.assert_same(*self.homes("named", self.repositories), ("install", "~/code"))
        self.assertIn("Your own hooks keep running", out)
        self.assertEqual(code, 0)

    def test_an_install_naming_places_without_repositories(self):
        steps = [("install", "--json", "~/nowhere", "~/empty")]
        _, err, code = self.assert_same(*self.homes("unnamed", self.repositories), *steps)
        self.assertIn("No git repository in", err)
        self.assertEqual(code, 3)

    def test_an_uninstall_after_an_install(self):
        steps = [("install", "~/code"), ("uninstall",)]
        out, _, code = self.assert_same(*self.homes("uninstall", self.repositories), *steps)
        self.assertIn("scan-on-clone uninstalled", out)
        self.assertEqual(code, 0)

    def test_an_uninstall_with_nothing_installed(self):
        out, _, code = self.assert_same(*self.homes("nothing"), ("uninstall",))
        self.assertIn("scan-on-clone was not installed.", out)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
