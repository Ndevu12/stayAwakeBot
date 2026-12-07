#!/usr/bin/env python3
"""When something in a repository went in: the commit, read from the repository's own history."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from stayawake.lib.git.run import LOCAL_TIMEOUT, run, stdout_bytes_fed

COMMIT = "commit"
ADDED = "added"
LINE = "line"
FILES = "files"

FILES_AT_MOST = 200           # files and commits dated; past this, findings get no date
SECONDS_AT_MOST = 120
_TEXT_AT_MOST = 2000          # longer matched text is not searched for
_CANDIDATES_AT_MOST = 50      # commits that changed the text's count, newest first
_READ_AT_MOST = 64 << 20      # a larger file is not compared with its commit

_COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_ANSWER = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64}) (\d{4}-\d{2}-\d{2})")
_FORMAT = "--format=%H %cs"
# A commit-graph file is a cache the repository supplies; a forged one rewrites what history says.
_HISTORY_AS_STORED = ["-c", "core.commitGraph=false"]


@dataclass(frozen=True)
class WentIn:
    """The commit something went in with, its committer date (YYYY-MM-DD), and how saw knows:
    `commit` for a commit itself, `added` for the commit that added a text to a file, `line` for the
    last commit that wrote a line, `files` for the last commit that changed any of a set of files."""

    commit: str
    date: str
    how: str


class History:
    """Asks one repository's history when things went in.

    A question git cannot answer for certain gets None, never a guess: a shallow clone, a file
    that differs from the last commit or was never committed, a link, anything inside `.git`, or
    git failing. Each question is asked once; questions about at most `FILES_AT_MOST` files and
    commits are asked, within `SECONDS_AT_MOST` in all. `unasked` and `uncommitted` count what went
    undated and why."""

    def __init__(self, repo: Path):
        self._repo = repo
        self._answers: dict[tuple, WentIn | None] = {}
        self._subjects: set = set()
        self._committed: dict[str, bool] = {}
        self._deadline = time.monotonic() + SECONDS_AT_MOST
        self._complete: bool | None = None
        self.unasked = 0
        self.uncommitted: set[str] = set()

    @property
    def shallow(self) -> bool:
        """Whether git says the repository's history is cut short."""
        return self._history() == "true"

    def _history(self) -> str | None:
        """`false` for a full history, `true` for a shallow one, None when git cannot say (not a
        repository, or git not answering)."""
        if self._complete is None:
            said = self._git(["rev-parse", "--is-shallow-repository"])
            self._complete = (said or "").strip() if (said or "").strip() in ("true", "false") else ""
        return self._complete or None

    def of_commit(self, commit: str) -> WentIn | None:
        """A commit's own date. Takes its full id."""
        if not _COMMIT_ID.fullmatch(commit):
            return None
        return self._ask(commit, ("commit", commit),
                         lambda: _parsed(self._git(["show", "-s", _FORMAT, commit, "--"]), COMMIT))

    def of_text(self, path: str, text: str, line: int | None) -> WentIn | None:
        """The commit that added a text to a file as it stands: the newest commit whose parent's
        version of the file did not hold it. Takes the path, relative to the repository folder, the
        text, and its 1-based line. Falls back to the line, then the file, when git cannot tell."""
        if not _plain(path):
            return None
        if not _searchable(text):
            return self.of_line(path, line) if line is not None else self.of_files([path])
        return self._ask(path, ("added", path, text, line), lambda: self._added(path, text, line))

    def of_line(self, path: str, line: int) -> WentIn | None:
        """The last commit that wrote one line of a file as it stands. Takes the path and the
        1-based line. Falls back to the file's last change when git cannot follow the line."""
        if not _plain(path) or not isinstance(line, int) or isinstance(line, bool) or line < 1:
            return None
        if ":" in path:  # `-L n,n:<path>` cannot name such a path
            return self.of_files([path])
        return self._ask(path, ("line", path, line), lambda: self._line(path, line))

    def of_files(self, paths: list[str]) -> WentIn | None:
        """The last commit that changed any of the files, as they stand. Takes the paths, relative
        to the repository folder."""
        named = tuple(sorted(set(paths)))
        if not named or not all(_plain(p) for p in named):
            return None
        return self._ask(named, ("files", named), lambda: self._files(named))

    def _added(self, path: str, text: str, line: int | None) -> WentIn | None:
        if not self._as_committed([path]):
            return None
        # A merge is searched against its first parent, so text a merge brings in is dated to it.
        said = self._git(["log", "--diff-merges=first-parent", "-s", f"-n{_CANDIDATES_AT_MOST}",
                          f"-S{text}", _FORMAT, "HEAD", "--", path])
        candidates = [_parsed(row, ADDED) for row in (said or "").splitlines()]
        if said and all(candidates):
            added = self._first_added(candidates, path, text.encode())
            if added is not None:
                return added
        if line is not None and isinstance(line, int) and line > 0 and ":" not in path:
            return self._line(path, line)
        return self._files((path,))

    def _first_added(self, candidates: list[WentIn], path: str, wanted: bytes) -> WentIn | None:
        """The newest candidate whose first parent's version of the file did not hold the text.
        Takes the candidates, newest first, the path and the text. Returns None when git cannot
        tell, or a parent's version is too large to read."""
        sizes = self._git(["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                          "".join(f"{c.commit}^:./{path}\n" for c in candidates))
        rows = (sizes or "").splitlines()
        if sizes is None or len(rows) != len(candidates):
            return None
        for candidate, row in zip(candidates, rows):
            parts = row.split(" ")
            if parts[-1:] == ["missing"]:
                return candidate
            if len(parts) != 3 or parts[1] != "blob" or not parts[2].isdigit():
                return None
            if int(parts[2]) > _READ_AT_MOST:
                return None
            body = self._blob(parts[0], int(parts[2]))
            if body is None:
                return None
            if wanted not in body:
                return candidate
        return None

    def _blob(self, blob: str, size: int) -> bytes | None:
        """One blob's bytes. Takes its id and the size git gave for it."""
        left = self._deadline - time.monotonic()
        if left <= 0 or not _COMMIT_ID.fullmatch(blob):
            return None
        out = stdout_bytes_fed(self._repo, [*_HISTORY_AS_STORED, "cat-file", "--batch"],
                               f"{blob}\n".encode(), timeout=min(LOCAL_TIMEOUT, max(1, int(left))))
        header, _, rest = (out or b"").partition(b"\n")
        if header.split(b" ") != [blob.encode(), b"blob", str(size).encode()]:
            return None
        return rest[:size]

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
        """Whether every file is in the last commit as it stands, so that commit's history speaks
        for it. A file checked out with Windows line endings counts as it stands."""
        if self._history() != "false":
            return False
        unknown = [p for p in paths if p not in self._committed]
        if unknown:
            said = self._git(["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                             "".join(f"HEAD:./{p}\n" for p in unknown))
            rows = (said or "").splitlines()
            for at, path in enumerate(unknown):
                head = rows[at].split(" ") if said is not None and len(rows) == len(unknown) else []
                self._committed[path] = (len(head) == 2 and head[1] == "blob"
                                         and _standing_matches(self._repo, path, head[0]))
                if not self._committed[path]:
                    self.uncommitted.add(path)
        return all(self._committed[p] for p in paths)

    def _ask(self, subject, key: tuple, ask) -> WentIn | None:
        """Answer a question once. Takes the file or commit it is about, the question, and how to
        ask it."""
        if key not in self._answers:
            new = subject not in self._subjects
            if (new and len(self._subjects) >= FILES_AT_MOST) or time.monotonic() >= self._deadline:
                self.unasked += 1
                return None
            self._subjects.add(subject)
            self._answers[key] = ask()
        return self._answers[key]

    def _git(self, args: list[str], fed: str | None = None) -> str | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            return None
        res = run(self._repo, [*_HISTORY_AS_STORED, *args],
                  timeout=min(LOCAL_TIMEOUT, max(1, int(left))), input_text=fed)
        return None if res is None or res.returncode != 0 else (res.stdout or "")


def _plain(path: object) -> bool:
    """Whether a path is a plain relative one git can be asked about: no control characters, which
    git's line-based input would read differently, nothing its argument checks would refuse, and
    nothing inside a `.git` folder, which git never checks out, so no commit speaks for it."""
    return (isinstance(path, str) and bool(path) and not path.startswith(("/", "-"))
            and not any(ord(c) < 32 or c == "\x7f" for c in path) and "%(" not in path
            and all(part not in ("", ".", "..") and not _names_git(part) for part in path.split("/")))


def _names_git(part: str) -> bool:
    """Whether a path part names a `.git` folder on some system: any case, with the trailing dots
    and spaces Windows drops, or as its short name `git~1`."""
    return part.casefold().rstrip(". ") in (".git", "git~1")


def _searchable(text: object) -> bool:
    """Whether a matched text can be searched for in history: not empty, not too long, and nothing
    git's argument checks would refuse."""
    return (isinstance(text, str) and 0 < len(text) <= _TEXT_AT_MOST and "\0" not in text
            and "%(" not in text)


def _standing_matches(repo: Path, path: str, committed: str) -> bool:
    """Whether a file on disk is the committed blob: a regular file inside the repository folder
    whose bytes, or its bytes with Windows line endings made plain, have the blob's id."""
    try:
        where = repo / path
        if not stat.S_ISREG(os.lstat(where).st_mode):
            return False
        if not os.path.realpath(where).startswith(os.path.realpath(repo).rstrip(os.sep) + os.sep):
            return False
        if os.path.getsize(where) > _READ_AT_MOST:
            return False
        data = where.read_bytes()
    except (OSError, ValueError):
        return False
    algorithm = {40: hashlib.sha1, 64: hashlib.sha256}.get(len(committed))
    if algorithm is None:
        return False
    return any(algorithm(b"blob %d\0" % len(content) + content).hexdigest() == committed
               for content in (data, data.replace(b"\r\n", b"\n")))


def _parsed(said: str | None, how: str) -> WentIn | None:
    match = _ANSWER.fullmatch((said or "").strip())
    return WentIn(match[1], match[2], how) if match else None
