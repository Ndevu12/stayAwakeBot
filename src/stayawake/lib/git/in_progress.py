#!/usr/bin/env python3
"""What a command saw ran in its holding copy left in progress: a merge, rebase, cherry-pick or
revert stopped before committing or for conflicts, or changes staged with the message git prepared
for them. Reads what git left there, and writes the files that carry it into the open folder's git
directory."""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

from stayawake.lib.git.run import SAW_OWNED, UNTRUSTED, run, stdout, stdout_bytes, stdout_bytes_fed
from stayawake.lib.git.index_copy import copy_index
from stayawake.utils import atomicwrite, pathsafe, scratch

MERGE = "merge"
REBASE = "rebase"
CHERRY_PICK = "cherry-pick"
REVERT = "revert"
STAGED = "staged"
CANNOT_CARRY = "the update stops for conflicts that cannot be brought into the folder"
CANNOT_CARRY_IN_PROGRESS = "the update stops in a way that cannot be brought into the folder"
FINISH_COMMAND = {MERGE: "git commit", REBASE: "git rebase --continue", CHERRY_PICK: "git cherry-pick --continue",
                  REVERT: "git revert --continue", STAGED: "git commit"}

_MARKERS = (("rebase-merge", REBASE), ("MERGE_HEAD", MERGE), ("CHERRY_PICK_HEAD", CHERRY_PICK),
            ("REVERT_HEAD", REVERT))
_NOT_CARRIED = ("rebase-apply", "sequencer")
_PREPARED_MESSAGES = ("MERGE_MSG", "SQUASH_MSG")
_UNDER_WAY = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer")
_REBASE_STATE = "rebase-merge"
_SEQUENCE_TODO = Path("sequencer") / "todo"
_FILE_MODES = (b"100644", b"100755")
_LARGEST_STATE_FILE = 64 << 20
_HEX = frozenset(b"0123456789abcdef")
_SHORTEST_ABBREVIATION = 4

_ONE_COMMIT = "one-commit"
_ONE_TREE = "one-tree"
_TEXT = "text"
_TODO = "todo"
_COUNT = "count"
_FLAG = "flag"
_COMMIT_LINES = "commit-lines"
_BRANCH = "branch"
_MERGE_MODE = "merge-mode"
_SIGNING = "signing"

_ROOT_FILES = {"MERGE_HEAD": _ONE_COMMIT, "MERGE_MSG": _TEXT, "MERGE_MODE": _MERGE_MODE, "SQUASH_MSG": _TEXT,
               "CHERRY_PICK_HEAD": _ONE_COMMIT, "REVERT_HEAD": _ONE_COMMIT, "REBASE_HEAD": _ONE_COMMIT,
               "ORIG_HEAD": _ONE_COMMIT, "AUTO_MERGE": _ONE_TREE}
_NEEDED = {MERGE: ("MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "ORIG_HEAD"),
           REBASE: ("REBASE_HEAD", "ORIG_HEAD", "MERGE_MSG"),
           CHERRY_PICK: ("CHERRY_PICK_HEAD", "MERGE_MSG"),
           REVERT: ("REVERT_HEAD", "MERGE_MSG"),
           STAGED: ()}
_KEPT_WHEN_PRESENT = {MERGE: ("AUTO_MERGE",), REBASE: ("AUTO_MERGE",), CHERRY_PICK: ("AUTO_MERGE",),
                      REVERT: ("AUTO_MERGE",), STAGED: ("MERGE_MSG", "SQUASH_MSG", "AUTO_MERGE", "ORIG_HEAD")}
_INCOMING_AT = {MERGE: "MERGE_HEAD", REBASE: f"{_REBASE_STATE}/onto", CHERRY_PICK: "CHERRY_PICK_HEAD",
                REVERT: "REVERT_HEAD"}
_INCOMING_PLACES = (("MERGE_HEAD", MERGE), (f"{_REBASE_STATE}/onto", REBASE), ("rebase-apply/onto", REBASE),
                    ("CHERRY_PICK_HEAD", CHERRY_PICK), ("REVERT_HEAD", REVERT))
_SEQUENCE_WORDS = {b"pick": CHERRY_PICK, b"revert": REVERT}
_REBASE_STATE_FILES = {
    "head-name": _BRANCH, "onto": _ONE_COMMIT, "orig-head": _ONE_COMMIT, "stopped-sha": _ONE_COMMIT,
    "git-rebase-todo": _TODO, "git-rebase-todo.backup": _TODO, "done": _TODO,
    "end": _COUNT, "msgnum": _COUNT, "message": _TEXT, "author-script": _TEXT, "patch": _TEXT,
    "interactive": _FLAG, "drop_redundant_commits": _FLAG, "no-reschedule-failed-exec": _FLAG,
    "rewritten-list": _COMMIT_LINES, "rewritten-pending": _COMMIT_LINES, "gpg_sign_opt": _SIGNING,
}
_REBASE_STATE_NEEDED = ("head-name", "onto", "orig-head", "git-rebase-todo", "done", "end", "msgnum")


@dataclass(frozen=True)
class Stopped:
    """What a command left in progress in the holding copy: the operation, the commit the update
    brings ("" when git names none), the tree the open folder's files take, the commit the holding
    copy's HEAD is on, each conflicted index entry as (path, mode, object, stage), each file git
    keeps for the operation as (place, sha256 of its bytes), and the commits a rebase has yet to
    replay. `files` holds those files' bytes, by their place in a git directory."""

    operation: str
    incoming: str
    landed: str
    head: str
    stages: tuple[tuple[str, str, str, str], ...]
    file_digests: tuple[tuple[str, str], ...]
    picks: tuple[str, ...] = ()
    files: dict = field(default_factory=dict, compare=False)

    @property
    def conflicts(self) -> tuple[str, ...]:
        """Name the paths left to resolve. Returns them sorted."""
        return tuple(sorted({path for path, _, _, _ in self.stages}))

    @property
    def merged_tree(self) -> str:
        """Name the merged tree git keeps in `AUTO_MERGE`. Returns it, or ""."""
        return _id_in(self.files.get("AUTO_MERGE", b""))

    def entries_by_path(self) -> dict[bytes, tuple[tuple[bytes, bytes, bytes], ...]]:
        """Group the conflicted index entries by path. Returns each path's (mode, object, stage)
        entries."""
        grouped: dict[bytes, list[tuple[bytes, bytes, bytes]]] = {}
        for path, mode, oid, stage in self.stages:
            grouped.setdefault(os.fsencode(path), []).append((mode.encode(), oid.encode(), stage.encode()))
        return {path: tuple(entries) for path, entries in grouped.items()}

    def record(self) -> dict:
        """Write what identifies this stop as JSON-ready values. Returns them."""
        return {"operation": self.operation, "incoming": self.incoming, "landed": self.landed,
                "head": self.head, "stages": [list(entry) for entry in self.stages],
                "file_digests": [list(entry) for entry in self.file_digests], "picks": list(self.picks)}

    @classmethod
    def from_record(cls, record: dict) -> "Stopped":
        """Read a stop back from what `record` wrote. Takes the record. Returns the stop. Raises
        KeyError or TypeError for anything else."""
        return cls(record["operation"], record["incoming"], record["landed"], record["head"],
                   tuple(tuple(entry) for entry in record["stages"]),
                   tuple(tuple(entry) for entry in record["file_digests"]), tuple(record["picks"]))


def operation_left(holding: Path) -> str:
    """Name the operation a command left in progress in the holding copy. Takes its git directory.
    Returns merge, rebase, cherry-pick, revert or staged, or "" when none is left that saw brings
    into a folder."""
    if any(os.path.lexists(holding / name) for name in _NOT_CARRIED):
        return ""
    found = [operation for marker, operation in _MARKERS if os.path.lexists(holding / marker)]
    if found:
        return found[0] if len(found) == 1 else ""
    return STAGED if any(os.path.lexists(holding / name) for name in _PREPARED_MESSAGES) else ""


def read(work: Path, holding: Path, base: str) -> "Stopped | str":
    """Read what a command left in progress in the holding copy, and write the tree the open
    folder's files take. Takes the holding work tree, its git directory and the commit the open
    folder is on. Returns what it left, or a sentence when it cannot be carried."""
    stages = unmerged_entries(work)
    cannot = CANNOT_CARRY if stages else CANNOT_CARRY_IN_PROGRESS
    operation = operation_left(holding)
    if not operation or stages is None:
        return cannot
    if any(mode not in _FILE_MODES for entries in stages.values() for mode, _, _ in entries):
        return cannot
    files = operation_files(holding, operation, base)
    if files is None:
        return cannot
    if operation in (MERGE, REBASE) and _id_in(files["ORIG_HEAD"]) != base:
        return cannot
    if operation == REBASE and (_id_in(files[f"{_REBASE_STATE}/orig-head"]) != base
                                or _id_in(files["REBASE_HEAD"])
                                != _id_in(files.get(f"{_REBASE_STATE}/stopped-sha", b""))):
        return cannot
    head = stdout(work, ["rev-parse", "--verify", "--quiet", "HEAD"], context=SAW_OWNED).strip()
    if not head or (operation != REBASE and head != base):
        return cannot
    landed = _landed_tree(work, holding, stages, len(head))
    if not landed:
        return cannot
    incoming = _id_in(files[_INCOMING_AT[operation]]) if operation in _INCOMING_AT else ""
    entries = tuple(sorted((os.fsdecode(path), mode.decode(), oid.decode(), stage.decode())
                           for path, listed in stages.items() for mode, oid, stage in listed))
    digests = tuple(sorted((place, hashlib.sha256(data).hexdigest()) for place, data in files.items()))
    picks = picks_in(files.get(f"{_REBASE_STATE}/git-rebase-todo", b""))
    return Stopped(operation, incoming, landed, head, entries, digests, picks, files)


def only_picks(todo: bytes) -> bool:
    """Tell whether a rebase todo holds nothing but picks. Takes its bytes. Returns the answer."""
    return _in_form(_TODO, todo)


def picks_in(todo: bytes) -> tuple[str, ...]:
    """Read the commits a rebase todo picks, in order. Takes the todo's bytes. Returns their ids."""
    return tuple(line.split(b" ")[1].decode() for line in todo.splitlines() if _is_pick(line))


def incoming_commits(holding: Path) -> tuple[str, tuple[str, ...]]:
    """Read the commits an operation in progress in the holding copy brings. Takes the holding git
    directory. Returns the operation and their ids, none when they cannot be read."""
    for place, operation in _INCOMING_PLACES:
        data = pathsafe.read_regular_no_follow(holding / place, _LARGEST_STATE_FILE)
        if data is None:
            continue
        named = tuple(line.decode() for line in data.split())
        return operation, (named if named and all(_is_object_id(line.encode()) for line in named) else ())
    return "", ()


def sequence_left(work: Path, holding: Path) -> "tuple[str, tuple[str, ...]] | None":
    """Read the commits a sequence of cherry-picks or reverts stopped in the holding copy has yet to
    apply. Takes the holding work tree and its git directory. Returns cherry-pick or revert with the
    commits, ("", ()) when no sequence is under way, or None when its list cannot be read."""
    if not os.path.lexists(holding / "sequencer"):
        return "", ()
    todo = pathsafe.read_regular_no_follow(holding / _SEQUENCE_TODO, _LARGEST_STATE_FILE)
    if todo is None:
        return None
    operation, commits = "", []
    for line in todo.splitlines():
        if not line.strip() or line.startswith(b"#"):
            continue
        words = line.split(b" ", 2)
        named = _SEQUENCE_WORDS.get(words[0])
        if named is None or len(words) < 2 or operation not in ("", named) or not _is_abbreviation(words[1]):
            return None
        operation = named
        full = stdout(work, ["rev-parse", "--verify", "--quiet", f"{words[1].decode()}^{{commit}}"],
                      context=SAW_OWNED).strip()
        if not _is_object_id(full.encode()):
            return None
        commits.append(full)
    return operation, tuple(commits)


def operation_in(holding: Path) -> str:
    """Name the operation in progress in the holding copy. Takes its git directory. Returns merge
    when a merge is under way, else rebase."""
    return MERGE if os.path.lexists(holding / "MERGE_HEAD") else REBASE


def unmerged_entries(work: Path) -> dict[bytes, tuple[tuple[bytes, bytes, bytes], ...]] | None:
    """Read the conflicted entries of the holding copy's index. Takes the holding work tree. Returns
    each conflicted path's (mode, object, stage) entries, or None when the index cannot be read."""
    listed = stdout_bytes(work, ["ls-files", "-s", "-u", "-z"], context=SAW_OWNED)
    if listed is None:
        return None
    found: dict[bytes, list[tuple[bytes, bytes, bytes]]] = {}
    for record in listed.split(b"\0"):
        if not record:
            continue
        described, _, path = record.partition(b"\t")
        parts = described.split(b" ")
        if len(parts) != 3 or not path:
            return None
        found.setdefault(path, []).append((parts[0], parts[1], parts[2]))
    return {path: tuple(entries) for path, entries in found.items()}


def versions_brought(work: Path, base: str, operation: str, incoming: tuple[str, ...], head: str,
                     left: tuple[str, ...] = ()) -> tuple[tuple[str, tuple[str, ...]], ...] | None:
    """List the other versions of files a stopped update brings: each incoming commit's version of
    each path it brings, the holding copy's HEAD's version of each path a rebase changed by moving
    HEAD, and the version of each path each commit left to apply brings. Takes the holding work
    tree, the open folder's commit, the operation, the incoming commits, the holding copy's HEAD and
    the commits left to apply. Returns (commit, paths) pairs, or None when they cannot be listed."""
    versions = []
    for commit in incoming:
        if operation in (CHERRY_PICK, REVERT):
            version = _as_applied(work, operation, commit)
        else:
            parted = stdout(work, ["merge-base", base, commit], context=SAW_OWNED).strip()
            if parted:
                names = _names(work, ["diff", "--name-only", "-z", parted, commit])
            else:
                names = _names(work, ["ls-tree", "-r", "-z", "--name-only", commit])
            version = None if names is None else (commit, names)
        if version is None:
            return None
        versions.append(version)
    if head not in (base, *incoming):
        moved = _names(work, ["diff", "--name-only", "-z", base, head])
        if moved is None:
            return None
        versions.append((head, moved))
    for commit in left:
        version = _as_applied(work, operation, commit)
        if version is None:
            return None
        versions.append(version)
    return tuple(versions)


def _as_applied(work: Path, operation: str, commit: str) -> "tuple[str, tuple[str, ...]] | None":
    """Name the version of the paths a commit changes that applying it brings: the commit's own
    when it is picked, its parent's when it is reverted. Takes the holding work tree, the operation
    and the commit. Returns (commit, paths), or None when they cannot be listed."""
    changed = changed_by(work, commit)
    if changed is None:
        return None
    if operation != REVERT:
        return commit, changed
    parent = stdout(work, ["rev-parse", "--verify", "--quiet", f"{commit}^"], context=SAW_OWNED).strip()
    return (parent, changed) if parent else None


def changed_by(repo: Path, commit: str) -> tuple[str, ...] | None:
    """List the paths a commit changes from its first parent, or every path of a commit with none.
    Takes a repository holding the commit and the commit. Returns the paths, or None when git could
    not list them."""
    parent = stdout(repo, ["rev-parse", "--verify", "--quiet", f"{commit}^"], context=UNTRUSTED).strip()
    args = ["diff", "--name-only", "-z", parent, commit] if parent else ["ls-tree", "-r", "-z", "--name-only", commit]
    listed = stdout_bytes(repo, args, context=UNTRUSTED)
    return None if listed is None else tuple(os.fsdecode(raw) for raw in listed.split(b"\0") if raw)


def commits_named(files: dict[str, bytes]) -> set[str]:
    """Collect every commit the operation's files name. Takes the files. Returns the commit ids."""
    named: set[str] = set()
    for place, data in files.items():
        form = _form_of(place)
        if form == _ONE_COMMIT:
            named.add(_id_in(data))
        elif form == _TODO:
            named.update(line.split(b" ")[1].decode() for line in data.splitlines()
                         if line.startswith(b"pick "))
        elif form == _COMMIT_LINES:
            named.update(word.decode() for line in data.splitlines() for word in line.split())
    return named


def branch_named(files: dict[str, bytes]) -> str:
    """Read the branch a rebase replays. Takes the operation's files. Returns its ref, `detached
    HEAD`, or "" for a merge."""
    return files.get(f"{_REBASE_STATE}/head-name", b"").decode().strip()


def stage_versions(work: Path) -> "tuple[tuple[str, tuple[str, ...]], ...] | None":
    """Write a tree of the objects each conflict stage of the holding copy's index holds. Takes the
    holding work tree. Returns (tree, paths) pairs, one per stage, or None for a stage whose tree
    misses an entry."""
    stages = unmerged_entries(work)
    if stages is None:
        return None
    versions = []
    for stage in (b"1", b"2", b"3"):
        entries = sorted((path, mode, oid) for path, listed in stages.items()
                         for mode, oid, at in listed if at == stage)
        if not entries:
            continue
        tree = _tree_of(work, entries)
        if not tree:
            return None
        versions.append((tree, tuple(os.fsdecode(path) for path, _, _ in entries)))
    return tuple(versions)


def _tree_of(work: Path, entries: list[tuple[bytes, bytes, bytes]]) -> str:
    """Write a tree holding each object at its path. Takes the holding work tree and the (path,
    mode, object) entries. Returns the tree id, or "" for a tree that misses an entry."""
    private = scratch.new_file("the index of one side of a conflict")
    try:
        private.unlink()
        env = {"GIT_INDEX_FILE": str(private)}
        feed = b"".join(b"%s %s\t%s\0" % (mode, oid, path) for path, mode, oid in entries)
        if stdout_bytes_fed(work, ["update-index", "-z", "--index-info"], feed, env=env, context=SAW_OWNED) is None:
            return ""
        written = run(work, ["write-tree"], env=env, context=SAW_OWNED)
        tree = written.stdout.strip() if written is not None and written.returncode == 0 else ""
        listed = stdout_bytes(work, ["ls-tree", "-r", "-z", "--full-tree", tree], context=SAW_OWNED) if tree else None
        if listed is None:
            return ""
        held = set()
        for record in listed.split(b"\0"):
            described, _, path = record.partition(b"\t")
            parts = described.split(b" ")
            if len(parts) == 3:
                held.add((path, parts[0], parts[2]))
        return tree if held == set(entries) else ""
    except OSError:
        return ""
    finally:
        scratch.release_path(private)


def trees_named(files: dict[str, bytes]) -> set[str]:
    """Collect every tree the operation's files name. Takes the files. Returns the tree ids."""
    return {_id_in(data) for place, data in files.items() if _form_of(place) == _ONE_TREE}


def every_object_is(repo: Path, ids: set[str], kind: str) -> bool:
    """Tell whether each id names an object of one kind the open folder holds. Takes the open
    folder, the ids and the kind, such as commit or tree. Returns the answer."""
    if not ids:
        return True
    feed = ("\n".join(sorted(ids)) + "\n").encode()
    listed = stdout_bytes_fed(repo, ["cat-file", "--batch-check=%(objectname) %(objecttype)"], feed,
                              context=UNTRUSTED)
    if listed is None:
        return False
    lines = listed.decode(errors="replace").splitlines()
    return len(lines) == len(ids) and all(line.endswith(f" {kind}") for line in lines)


class Placed:
    """The operation's files written into the open folder's git directory, what each name held
    before, and the folders made for them."""

    def __init__(self, gitdir: Path, previous: dict[str, bytes | None], made: tuple[str, ...]):
        self.gitdir, self.previous, self.made = gitdir, previous, made

    def take_back(self) -> bool:
        """Restore each name's earlier contents and remove each name that did not exist. Returns
        whether every one is restored."""
        whole = True
        for place, data in self.previous.items():
            target = self.gitdir / place
            if data is not None:
                whole = atomicwrite.replace(target, data, mode=atomicwrite.AS_A_PLAIN_WRITE) and whole
                continue
            try:
                if os.path.lexists(target):
                    target.unlink()
            except OSError:
                whole = False
        for folder in self.made:
            shutil.rmtree(self.gitdir / folder, ignore_errors=True)
            whole = whole and not os.path.lexists(self.gitdir / folder)
        return whole


def place(gitdir: Path, files: dict[str, bytes]) -> Placed | None:
    """Write the files an operation in progress keeps into the open folder's git directory. Takes
    the git directory and the files by their place in it. Returns what was written, or None when
    another operation is under way there or a file could not be written, with every name put
    back."""
    if any(os.path.lexists(gitdir / name) for name in _UNDER_WAY):
        return None
    made = tuple(sorted({name.split("/", 1)[0] for name in files if "/" in name}))
    previous: dict[str, bytes | None] = {}
    for name in files:
        if "/" not in name and os.path.lexists(gitdir / name):
            earlier = pathsafe.read_regular_no_follow(gitdir / name, _LARGEST_STATE_FILE)
            if earlier is None:
                return None
            previous[name] = earlier
        else:
            previous[name] = None
    placed = Placed(gitdir, previous, made)
    try:
        for folder in made:
            atomicwrite.make_folder(gitdir / folder)
    except OSError:
        placed.take_back()
        return None
    for name, data in files.items():
        if not atomicwrite.replace(gitdir / name, data, mode=atomicwrite.AS_A_PLAIN_WRITE):
            placed.take_back()
            return None
    return placed


def operation_files(holding: Path, operation: str, base: str) -> dict[str, bytes] | None:
    """Read the files git keeps for an operation in progress in the holding copy, each checked
    against the form git writes it in. Takes the holding git directory, the operation and the
    commit the open folder is on. Returns them by their place in a git directory, or None when one
    is missing or not in that form."""
    names = [*_NEEDED[operation], *(name for name in _KEPT_WHEN_PRESENT[operation]
                                    if os.path.lexists(holding / name))]
    if operation == REBASE:
        try:
            listed = sorted(entry.name for entry in os.scandir(holding / _REBASE_STATE))
        except OSError:
            return None
        if not set(listed) <= set(_REBASE_STATE_FILES) or not set(_REBASE_STATE_NEEDED) <= set(listed):
            return None
        names += [f"{_REBASE_STATE}/{name}" for name in listed]
    files: dict[str, bytes] = {}
    for name in dict.fromkeys(names):
        data = pathsafe.read_regular_no_follow(holding / name, _LARGEST_STATE_FILE)
        if data is None or not _in_form(_form_of(name), data):
            return None
        files[name] = data
    if operation == STAGED and _id_in(files.get("ORIG_HEAD", b"")) != base:
        files.pop("ORIG_HEAD", None)
    return files


def _form_of(place: str) -> str:
    """Return the form git writes the file at `place` in. Takes its place in a git directory."""
    if place.startswith(f"{_REBASE_STATE}/"):
        return _REBASE_STATE_FILES[place.split("/", 1)[1]]
    return _ROOT_FILES[place]


def _in_form(form: str, data: bytes) -> bool:
    """Tell whether a file's bytes are in the form git writes it in. Takes the form and the bytes.
    Returns the answer."""
    if form == _TEXT:
        return True
    if form == _FLAG:
        return data == b""
    if form in (_ONE_COMMIT, _ONE_TREE):
        return data.endswith(b"\n") and _is_object_id(data[:-1])
    if form == _COUNT:
        return data.endswith(b"\n") and data[:-1].isdigit()
    if form == _MERGE_MODE:
        return data in (b"", b"no-ff")
    if form == _SIGNING:
        return data.startswith(b"-S") and not any(byte in b" \t\r\n" for byte in data)
    if form == _BRANCH:
        name = data[:-1] if data.endswith(b"\n") else b""
        return name == b"detached HEAD" or (name.startswith(b"refs/heads/") and data.count(b"\n") == 1
                                            and not any(byte in b" \t\r~^:?*[\\" for byte in name))
    lines = data.splitlines()
    if form == _COMMIT_LINES:
        return all(line.split() and all(_is_object_id(word) for word in line.split()) for line in lines)
    return all(not line or line.startswith(b"#") or _is_pick(line) for line in lines)


def _is_pick(line: bytes) -> bool:
    """Tell whether a todo line picks one commit. Takes the line. Returns the answer."""
    words = line.split(b" ", 2)
    return len(words) >= 2 and words[0] == b"pick" and _is_object_id(words[1])


def _is_object_id(word: bytes) -> bool:
    """Tell whether `word` is a full object id. Takes the bytes. Returns the answer."""
    return len(word) in (40, 64) and set(word) <= _HEX


def _is_abbreviation(word: bytes) -> bool:
    """Tell whether `word` is an object id or the start of one. Takes the bytes. Returns the
    answer."""
    return _SHORTEST_ABBREVIATION <= len(word) <= 64 and set(word) <= _HEX


def _id_in(data: bytes) -> str:
    """Read the one object id a file names. Takes its bytes. Returns the id, or ""."""
    return data.strip().decode() if _is_object_id(data.strip()) else ""


def _names(work: Path, args: list[str]) -> tuple[str, ...] | None:
    """List the paths a NUL-separated git listing names. Takes the holding work tree and the
    arguments. Returns the paths, or None when git could not list them."""
    listed = stdout_bytes(work, args, context=SAW_OWNED)
    if listed is None:
        return None
    return tuple(os.fsdecode(raw) for raw in listed.split(b"\0") if raw)


def _landed_tree(work: Path, holding: Path, stages: dict, width: int) -> str:
    """Write the tree the open folder's files take: the holding index, with each conflicted path
    holding the bytes on disk in the holding work tree, conflict markers included. Takes the
    holding work tree, its git directory, the conflicted entries and the width of an object id.
    Returns the tree id, or "" when it could not be written."""
    private = scratch.new_file("the index a stopped update leaves in the folder")
    try:
        copy_index(holding / "index", private)
        env = {"GIT_INDEX_FILE": str(private)}
        zero = b"0" * width
        feed = []
        for path, entries in sorted(stages.items()):
            feed.append(b"0 %s\t%s\0" % (zero, path))
            on_disk = work / os.fsdecode(path)
            try:
                found = os.lstat(on_disk)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(found.st_mode):
                return ""
            hashed = run(work, ["hash-object", "-w", "--no-filters", "--", os.fsdecode(path)],
                         context=SAW_OWNED)
            if hashed is None or hashed.returncode != 0 or not hashed.stdout.strip():
                return ""
            by_stage = {stage: mode for mode, _, stage in entries}
            mode = by_stage.get(b"2") or by_stage.get(b"3") or by_stage.get(b"1")
            feed.append(b"%s %s\t%s\0" % (mode, hashed.stdout.strip().encode(), path))
        if feed and stdout_bytes_fed(work, ["update-index", "-z", "--index-info"], b"".join(feed), env=env,
                                     context=SAW_OWNED) is None:
            return ""
        written = run(work, ["write-tree"], env=env, context=SAW_OWNED)
        return written.stdout.strip() if written is not None and written.returncode == 0 else ""
    except OSError:
        return ""
    finally:
        scratch.release_path(private)
