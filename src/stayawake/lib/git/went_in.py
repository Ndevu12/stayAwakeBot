#!/usr/bin/env python3
"""When something in a repository went in: the commit, read from the repository's own history."""
from __future__ import annotations

import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from stayawake.lib.git.run import LOCAL_TIMEOUT, run

COMMIT = "commit"
LINE = "line"
FILES = "files"

QUESTIONS_AT_MOST = 200
SECONDS_AT_MOST = 120

_COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_ANSWER = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64}) (\d{4}-\d{2}-\d{2})")
_FORMAT = "--format=%H %cs"


@dataclass(frozen=True)
class WentIn:
    """The commit something went in with, its committer date (YYYY-MM-DD), and how saw knows:
    `commit` for a commit itself, `line` for the last commit that wrote a line, `files` for the
    last commit that changed any of a set of files."""

    commit: str
    date: str
    how: str


class History:
    """Asks one repository's history when things went in.

    A question git cannot answer for certain gets None, never a guess: a shallow clone, a file
    that differs from the last commit or was never committed, or git failing. Each question is
    asked once; at most `QUESTIONS_AT_MOST` are asked, within `SECONDS_AT_MOST` in all."""

    def __init__(self, repo: Path):
        self._repo = repo
        self._answers: dict[tuple, WentIn | None] = {}
        self._deadline = time.monotonic() + SECONDS_AT_MOST
        self._shallow: bool | None = None
        self.unasked = 0

    @property
    def shallow(self) -> bool:
        """Whether the repository's history is cut short (or git could not say)."""
        if self._shallow is None:
            said = self._git(["rev-parse", "--is-shallow-repository"])
            self._shallow = said is None or said.strip() != "false"
        return self._shallow

    def of_commit(self, commit: str) -> WentIn | None:
        """A commit's own date. Takes its full id."""
        if not _COMMIT_ID.fullmatch(commit):
            return None
        return self._ask(("commit", commit),
                         lambda: _parsed(self._git(["show", "-s", _FORMAT, commit, "--"]), COMMIT))

    def of_line(self, path: str, line: int) -> WentIn | None:
        """The last commit that wrote one line of a file as it stands. Takes the path, relative to
        the repository folder, and the 1-based line. Falls back to the file's last change when git
        cannot follow the line."""
        if not _plain(path) or not isinstance(line, int) or isinstance(line, bool) or line < 1:
            return None
        if ":" in path:  # `-L n,n:<path>` cannot name such a path
            return self.of_files([path])
        return self._ask(("line", path, line), lambda: self._line(path, line))

    def of_files(self, paths: list[str]) -> WentIn | None:
        """The last commit that changed any of the files, as they stand. Takes the paths, relative
        to the repository folder."""
        named = tuple(sorted(set(paths)))
        if not named or not all(_plain(p) for p in named):
            return None
        return self._ask(("files", named), lambda: self._files(named))

    def _line(self, path: str, line: int) -> WentIn | None:
        if not self._as_committed([path]):
            return None
        said = self._git(["log", "-1", "-s", _FORMAT, "-L", f"{line},{line}:{path}", "HEAD", "--"])
        return _parsed(said, LINE) if said is not None else self._files((path,))

    def _files(self, paths: tuple[str, ...]) -> WentIn | None:
        if not self._as_committed(paths):
            return None
        return _parsed(self._git(["log", "-1", _FORMAT, "HEAD", "--", *paths]), FILES)

    def _as_committed(self, paths) -> bool:
        """Whether every file is in the last commit exactly as it stands, so that commit's history
        speaks for it."""
        if self.shallow or not all(_regular_file(self._repo, p) for p in paths):
            return False
        paths = list(paths)
        committed = self._git(["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                              "".join(f"HEAD:./{p}\n" for p in paths))
        standing = self._git(["hash-object", "--no-filters", "--", *paths])
        if committed is None or standing is None:
            return False
        in_head = [line.split(" ") for line in committed.splitlines()]
        on_disk = standing.split()
        return (len(in_head) == len(on_disk) == len(paths)
                and all(head == [now, "blob"] for head, now in zip(in_head, on_disk)))

    def _ask(self, key: tuple, ask) -> WentIn | None:
        if key not in self._answers:
            if len(self._answers) >= QUESTIONS_AT_MOST or time.monotonic() >= self._deadline:
                self.unasked += 1
                return None
            self._answers[key] = ask()
        return self._answers[key]

    def _git(self, args: list[str], fed: str | None = None) -> str | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            return None
        res = run(self._repo, args, timeout=min(LOCAL_TIMEOUT, max(1, int(left))), input_text=fed)
        return None if res is None or res.returncode != 0 else (res.stdout or "")


def _plain(path: object) -> bool:
    """Whether a path is a plain relative one git can be asked about."""
    return (isinstance(path, str) and bool(path) and not path.startswith(("/", "-"))
            and "\0" not in path and "\n" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")))


def _regular_file(repo: Path, path: str) -> bool:
    """Whether a path is a regular file inside the repository folder, so reading it cannot wait on a
    device or a pipe, or leave the folder through a link."""
    try:
        if not stat.S_ISREG(os.lstat(repo / path).st_mode):
            return False
        inside = os.path.realpath(repo)
        return os.path.realpath(repo / path).startswith(inside.rstrip(os.sep) + os.sep)
    except (OSError, ValueError):
        return False


def _parsed(said: str | None, how: str) -> WentIn | None:
    match = _ANSWER.fullmatch((said or "").strip())
    return WentIn(match[1], match[2], how) if match else None
