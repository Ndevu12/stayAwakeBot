"""Builds one side's sandbox from a row: a home, a working folder and, when the row's repository is
cloned from one, an origin. Everything a command or a fixture writes stays under the sandbox root."""
import os
import re
import shutil
import subprocess
from pathlib import Path

from stayawake.lib.git.run import is_standin
from tests.support.isolation import REAL_HOME, TEST_IDENTITY, environment_for
from tests.support.parity.repository import build_repository
from tests.support.samples import INFECTED_PROJECT
from tests.support.rust_probe import TARGET_DIR

LEFT_OUT = ("GIT_", "SAW_", "XDG_", "SSH_")
IDENTITY = {"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid", "GIT_COMMITTER_NAME": "a",
            "GIT_COMMITTER_EMAIL": "a@example.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
            "GIT_COMMITTER_DATE": "1700000000 +0000"}
PLACEHOLDER = re.compile(r"\{(folder|home|origin|root|program:[\w.-]+|sample:[\w./-]+|rev:[\w./~^-]+)\}")
REFUSED_GIT = frozenset({"worktree", "merge-tree", "pack-objects"})


def sandbox_path() -> str:
    """List the inherited PATH's absolute folders outside the real home that hold no git stand-in."""
    kept = []
    for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
        place = Path(folder)
        if not folder or not place.is_absolute() or place == REAL_HOME or REAL_HOME in place.parents:
            continue
        if (place / "git").is_file() and is_standin(place / "git"):
            continue
        kept.append(folder)
    return os.pathsep.join(kept)


def subcommand(words: list) -> str:
    """Name the git subcommand in an argument list, past `-c` and `-C` and their values."""
    skip = False
    for word in words:
        if skip or word in ("-c", "-C"):
            skip = not skip
            continue
        if not str(word).startswith("-"):
            return str(word)
    return ""


class Sandbox:
    """Holds one side's world: `root` holds the home, the folder, the origin and the temporary folder."""

    def __init__(self, root: Path):
        self.root = root
        self.home, self.folder, self.origin = root / "home", root / "folder", root / "origin.git"
        self.seed, self.temporary = root / "seed", root / "tmp"
        for made in (self.home, self.folder, self.temporary):
            made.mkdir(parents=True)
        inherited = {name: value for name, value in os.environ.items() if not name.startswith(LEFT_OUT)}
        self.environment = {**inherited, **environment_for(self.home), "GIT_CONFIG_NOSYSTEM": "1",
                            "TMPDIR": str(self.temporary), "PATH": sandbox_path()}
        self.git_program = shutil.which("git", path=self.environment["PATH"]) or "git"

    @classmethod
    def built(cls, root: Path, home: dict, folder: dict) -> "Sandbox":
        """Build a sandbox from a row's home and folder. Returns it."""
        sandbox = cls(root)
        sandbox.write(sandbox.home, {".gitconfig": TEST_IDENTITY, **home})
        sandbox.write(sandbox.folder, folder.get("files") or {})
        build_repository(sandbox, folder.get("repository") or [])
        return sandbox

    def filled(self, value):
        """Put the sandbox's paths in place of the placeholders in a text or bytes value."""
        if isinstance(value, bytes):
            return os.fsencode(self.filled(os.fsdecode(value)))
        if not isinstance(value, str):
            return value
        return PLACEHOLDER.sub(lambda found: self._place(found[1]), value)

    def _place(self, name: str) -> str:
        if name.startswith("program:"):
            return str(TARGET_DIR / "debug" / name.split(":", 1)[1])
        if name.startswith("sample:"):
            return INFECTED_PROJECT[name.split(":", 1)[1]]()
        if name.startswith("rev:"):
            return self.git(self.folder, "rev-parse", "--verify", name.split(":", 1)[1]).strip()
        return str({"folder": self.folder, "home": self.home, "origin": self.origin, "root": self.root}[name])

    def path_name(self, name) -> str:
        """Read a file name given as text, with placeholders, or as bytes."""
        return os.fsdecode(name) if isinstance(name, bytes) else self.filled(str(name))

    def write(self, top: Path, files: dict) -> None:
        """Write files under a folder: text, bytes, {content, mode} or {link}."""
        for name, entry in files.items():
            path = top / self.path_name(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(entry, dict) and "link" in entry:
                path.unlink(missing_ok=True)
                path.symlink_to(self.filled(entry["link"]))
                continue
            content = entry.get("content", "") if isinstance(entry, dict) else entry
            filled = self.filled(content if content is not None else "")
            path.write_bytes(filled if isinstance(filled, bytes) else str(filled).encode())
            if isinstance(entry, dict) and "mode" in entry:
                mode = entry["mode"]
                path.chmod(int(mode, 8) if isinstance(mode, str) else int(mode))

    def git(self, cwd: Path, *args) -> str:
        """Run a plain git in the sandbox with the fixed identity and date. Returns what it printed."""
        words = [self.filled(arg) if isinstance(arg, (str, bytes)) else str(arg) for arg in args]
        if subcommand(words) in REFUSED_GIT:
            raise ValueError(f"a fixture does not run git {subcommand(words)}")
        done = subprocess.run([self.git_program, *words], cwd=cwd, env={**self.environment, **IDENTITY},
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        if done.returncode:
            raise RuntimeError(f"git {words} failed in {cwd}: {done.stderr.decode(errors='replace')}")
        return done.stdout.decode("utf-8", "surrogateescape")
