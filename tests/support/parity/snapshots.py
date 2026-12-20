"""Reads what one side left after a step, one entry per compared field: its output (JSON when it
parses), its error stream, its exit, the working folder, the home, saw's records and the origin."""
import json
import os
from pathlib import Path

STATE_FILES = ("HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "MERGE_MSG", "AUTO_MERGE", "CHERRY_PICK_HEAD",
               "REVERT_HEAD", "index.lock")
REFS_FORMAT = "%(objectname) %(refname) %(symref)"
RECORD_FIELDS = ("records:", "no-records:")
RECORD_HOMES = ("XDG_STATE_HOME", "XDG_CACHE_HOME")


def tree_of(top: Path, skipped: tuple = ()) -> dict:
    """Read every file, folder and link under a folder, with its bytes, target or mode."""
    found = {}
    for folder, names, files in os.walk(top):
        names[:] = [name for name in names if os.path.relpath(Path(folder) / name, top) not in skipped]
        for name in names + [file for file in files if os.path.relpath(Path(folder) / file, top) not in skipped]:
            path = Path(folder) / name
            state = path.lstat()
            key = str(path.relative_to(top))
            if path.is_symlink():
                found[key] = ["link", os.readlink(path)]
            elif path.is_dir():
                found[key] = ["folder", oct(state.st_mode & 0o7777)]
            else:
                found[key] = ["file", path.read_bytes().decode("utf-8", "surrogateescape"), oct(state.st_mode & 0o7777)]
    return found


def readable(text: str):
    """Read a text as JSON when it parses, else keep the text."""
    try:
        return json.loads(text)
    except ValueError:
        return text


def folder_snapshot(sandbox) -> dict:
    """Read the working folder: every file with its mode and contents and, for a repository, the
    index, the refs, HEAD and git's state files."""
    snapshot = {"files": tree_of(sandbox.folder, (".git",))}
    git_dir = sandbox.folder / ".git"
    if not git_dir.is_dir():
        return snapshot
    state = {name: (git_dir / name).read_bytes().decode("utf-8", "surrogateescape")
             for name in STATE_FILES if (git_dir / name).is_file()}
    stash = git_dir / "logs" / "refs" / "stash"
    if stash.is_file():
        state["stash"] = stash.read_text(errors="surrogateescape")
    snapshot.update(index=sandbox.git(sandbox.folder, "ls-files", "-s"),
                    refs=sandbox.git(sandbox.folder, "for-each-ref", f"--format={REFS_FORMAT}"),
                    state=state, left=sorted(path.name for path in git_dir.glob("*.saw*")))
    return snapshot


def home_snapshot(sandbox) -> dict:
    """Read the whole home, each JSON file's contents parsed."""
    found = tree_of(sandbox.home)
    for name, entry in found.items():
        if entry[0] == "file" and name.endswith(".json"):
            entry[1] = readable(entry[1])
    return found


def records_snapshot(sandbox, pattern: str) -> list:
    """Read saw's records that match a glob, under the state and cache folders the sandbox gives both builds."""
    folders = [Path(sandbox.environment[name]) / "saw" for name in RECORD_HOMES]
    return [readable(path.read_text(errors="surrogateescape")) for folder in folders for path in sorted(folder.glob(pattern))
            if path.is_file()]


def origin_snapshot(sandbox):
    """Read the origin's refs and HEAD, or None when the row has no origin."""
    if not sandbox.origin.is_dir():
        return None
    return {"refs": sandbox.git(sandbox.origin, "for-each-ref", f"--format={REFS_FORMAT}"),
            "HEAD": (sandbox.origin / "HEAD").read_text()}


def answer_of(sandbox, done, compared: tuple) -> dict:
    """Read the compared fields of one side after a step. Takes the sandbox, the finished process and
    the field names. Returns each field's value."""
    readers = {"output": lambda: readable(done.stdout.decode("utf-8", "surrogateescape")),
               "stderr": lambda: done.stderr.decode("utf-8", "surrogateescape"),
               "exit": lambda: done.returncode,
               "folder": lambda: folder_snapshot(sandbox),
               "home": lambda: home_snapshot(sandbox),
               "origin": lambda: origin_snapshot(sandbox)}
    return {name: records_snapshot(sandbox, name.split(":", 1)[1]) if name.startswith(RECORD_FIELDS) else readers[name]()
            for name in compared}
