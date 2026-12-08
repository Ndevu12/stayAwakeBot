#!/usr/bin/env python3
"""Carry what a command left in progress in saw's holding copy into the open folder, and put the open
folder back on a tree saw let in.

The open folder is not written until `apply`. The git saw runs here uses the contexts that keep a
repository's hooks, filters and configuration from deciding what runs.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from stayawake.lib.git import holding_directory, in_progress, owned, subcommand_options
from stayawake.lib.git.query import files_brought
from stayawake.lib.git.run import SAW_OWNED, UNTRUSTED, run_ok, stdout
from stayawake.lib.git.typed_command import TypedCommand
from stayawake.lib.git.write.branch import update_refs
from stayawake.lib.git.write.checkouts import Checkout
from stayawake.lib.git.write.transfer import adopt_objects, missing_objects
from stayawake.lib.git.write.working_tree import PreparedMove, changes_in_the_way, uncommitted_paths
from stayawake.utils import pathsafe


WRITE_LEFT_PART_WAY = ("the update could not be written into the open folder, and the folder may have "
                       "changed; check it with git status")
PUT_BACK_LEFT_PART_WAY = "the folder could not be put back, and it may have changed; check it with git status"
IN_PROGRESS = "in-progress"
UNCARRIED = "uncarried-in-progress"
CONFLICT_VERSIONS_UNREAD = "the versions of conflicted files the update leaves could not be read"


@dataclass(frozen=True)
class Arrived:
    """What a command produced outside the open folder. `written` holds the sha256 each file it
    writes into the folder must hold, by path. `versions` names other versions of files the update
    brings, as (commit, paths), and `stopped` what the command left in progress, when it did.
    `finished` is whether git finished the command. `bring_in` is the git subcommand and commit
    that bring in exactly the checked commit, for a pull that stopped in a way that cannot be
    carried, and `left_out` says why such a stop stays out of the folder."""

    root: Path
    paths: tuple[str, ...]
    mode: str
    commit: str
    base: str
    head: str
    refs: tuple[tuple[str, str, str], ...]
    written: tuple[tuple[str, str], ...] = ()
    versions: tuple[tuple[str, tuple[str, ...]], ...] = ()
    stopped: "in_progress.Stopped | None" = None
    bring_in: tuple[str, ...] = ()
    finished: bool = False
    left_out: str = ""


def continues_a_rebase(command: TypedCommand) -> bool:
    """Tell whether a git command continues or skips ahead in a rebase in progress. Takes the
    command. Returns the answer."""
    reading = subcommand_options.resolve("rebase", list(command.rest)) if command.sub == "rebase" else None
    return reading is not None and reading.last("--continue", "--skip") is not None


def rebase_left(repo: Path) -> "tuple[str, tuple[str, ...], bool] | str | None":
    """Read what a rebase in progress in `repo` has left to do. Takes the open folder. Returns the
    commit it replays onto, the commits it has left and whether its todo holds nothing but picks;
    None when no rebase is in progress, or a sentence when its state cannot be read."""
    gitdir = _git_dir(Path(repo))
    if gitdir is None:
        return "the open folder is not a git checkout"
    if os.path.lexists(gitdir / "rebase-apply"):
        return "the rest of this rebase cannot be checked"
    if not os.path.lexists(gitdir / "rebase-merge"):
        return None
    onto = pathsafe.read_regular_no_follow(gitdir / "rebase-merge" / "onto", 4096)
    todo = pathsafe.read_regular_no_follow(gitdir / "rebase-merge" / "git-rebase-todo", 64 << 20)
    if onto is None or todo is None:
        return "the rest of this rebase cannot be checked"
    return onto.decode(errors="replace").strip(), in_progress.picks_in(todo), in_progress.only_picks(todo)


def claim(into: Path) -> None:
    """Mark the holding repository and its work tree as ones this process may write. Takes the
    holding directory. Returns nothing."""
    for made in (Path(into) / holding_directory.REPOSITORY, Path(into) / holding_directory.WORK_TREE):
        if made.is_dir():
            owned.own(made)


def apply(repo: Path, into: Path, arrived: Arrived) -> str:
    """Carry what a command left in progress into `repo`. Takes the open folder, the holding
    directory and what prepare stored. Returns "" when the folder holds it, else a sentence that
    also names a folder that may have changed."""
    repo = Path(repo).resolve()
    claim(into)
    if arrived.mode != IN_PROGRESS:
        return arrived.left_out or in_progress.CANNOT_CARRY
    return _apply_in_progress(repo, Path(into) / holding_directory.REPOSITORY, arrived)


def arrived_in_progress(work: Path, holding: Path, base: str, kind: str, finished: bool) -> "Arrived | str":
    """Describe what a command left in progress in the holding copy brings. Takes the holding work
    tree, its git directory, the open folder's commit, the command's kind and whether git finished
    the command. Returns what arrived: what to carry into the folder, or an update to check that
    stays out of it. Returns a sentence when neither can be described."""
    staged = in_progress.stage_versions(work)
    if staged is None:
        return CONFLICT_VERSIONS_UNREAD
    stopped = in_progress.read(work, holding, base)
    if isinstance(stopped, str):
        return _arrived_uncarried(work, holding, base, kind, stopped, staged)
    changed = files_brought(work, base, stopped.landed, context=SAW_OWNED)
    names = None if changed is None else tuple(dict.fromkeys((*changed, *stopped.conflicts)))
    incoming = (stopped.incoming,) if stopped.incoming else ()
    versions = in_progress.versions_brought(work, base, stopped.operation, incoming, stopped.head, stopped.picks)
    merged = stopped.merged_tree
    if versions is not None and merged and merged != stopped.landed:
        merged_names = files_brought(work, base, merged, context=SAW_OWNED)
        versions = None if merged_names is None else (*versions, (merged, merged_names))
    if names is None or versions is None:
        return "the files the update brings could not be listed"
    return Arrived(work, names, IN_PROGRESS, stopped.incoming or stopped.landed, base, _head_text(holding), (),
                   versions=(*versions, *staged), stopped=stopped, finished=finished)


def _arrived_uncarried(work: Path, holding: Path, base: str, kind: str, why: str,
                       staged: tuple[tuple[str, tuple[str, ...]], ...]) -> "Arrived | str":
    """Describe a stop that cannot be carried into the folder: an update to check that stays out of
    it, with the commits it brings, those a sequence of picks or reverts has yet to apply and each
    version of a conflicted file it leaves. Takes the holding work tree, its git directory, the
    open folder's commit, the command's kind, why it stays out and those versions. Returns what
    arrived, or that reason when none of them can be read."""
    operation, incoming = in_progress.incoming_commits(holding)
    sequence = in_progress.sequence_left(work, holding)
    head = stdout(work, ["rev-parse", "--verify", "--quiet", "HEAD"], context=SAW_OWNED).strip()
    if sequence is None or not head:
        return why
    sequenced, left = sequence
    if not (incoming or left or staged):
        return why
    versions = in_progress.versions_brought(work, base, operation or sequenced, incoming, head, left)
    if versions is None:
        return why
    bring_in = (in_progress.operation_in(holding), incoming[0]) if kind == "pull" and incoming else ()
    return Arrived(work, (), UNCARRIED, incoming[0] if incoming else head, base, _head_text(holding), (),
                   versions=(*versions, *staged), bring_in=bring_in, left_out=why)


def _apply_in_progress(repo: Path, bare: Path, arrived: Arrived) -> str:
    """Carry what a command left in progress into `repo`: the checked files, the index entries
    including conflicted ones, and the operation's state. Takes the open folder, the holding
    repository and what prepare stored. Returns "" when the folder holds it, else a sentence that
    also names a folder that may have changed."""
    stopped = in_progress.read(arrived.root, bare, arrived.base)
    if isinstance(stopped, str) or stopped != arrived.stopped:
        return "the holding directory no longer holds the checked update. Run the command again"
    if stdout(repo, ["rev-parse", "--verify", "--quiet", "HEAD"], context=UNTRUSTED).strip() != arrived.base:
        return "the open folder changed while the update was checked"
    gitdir = _git_dir(repo)
    if gitdir is None:
        return "the open folder is not a git checkout"
    head = _head_text(repo)
    if stopped.operation == in_progress.REBASE and in_progress.branch_named(stopped.files) != (
            head.removeprefix("ref: ").strip() if head.startswith("ref: ") else "detached HEAD"):
        return "the open folder changed while the update was checked"
    trees = in_progress.trees_named(stopped.files)
    tips = [tip for tip in (stopped.incoming, stopped.landed, stopped.head, *sorted(trees)) if tip]
    why = adopt_objects(repo, bare, tips, [arrived.base])
    if why:
        return f"the update could not be copied into the open folder: {why}"
    if not (in_progress.every_object_is(repo, in_progress.commits_named(stopped.files) | {stopped.head}, "commit")
            and in_progress.every_object_is(repo, trees, "tree")):
        return "the update could not be copied into the open folder"
    stages = stopped.entries_by_path()
    if missing_objects(repo, [oid.decode() for entries in stages.values() for _, oid, _ in entries]) != []:
        return "the update could not be copied into the open folder"
    way = changes_in_the_way(repo, stopped.landed)
    before = uncommitted_paths(repo)
    if way is None or before is None:
        return "the folder was not changed: its uncommitted work could not be read"
    if way.blocking or way.carryable or set(before) & set(stages):
        return "uncommitted work would be overwritten, so the folder was not changed"
    move = PreparedMove(repo, Checkout(repo, gitdir), arrived.base, stopped.landed,
                        conflict_stages=stages)
    if not move.prepare():
        move.release()
        return "the update could not be written into the open folder"
    placed = in_progress.place(gitdir, stopped.files)
    if placed is None:
        move.release()
        return "the update could not be written into the open folder"
    expected = {os.fsencode(rel): digest for rel, digest in arrived.written}
    if move.apply(expected) and (stopped.operation != in_progress.REBASE or _write_head(gitdir, stopped.head)):
        move.release()
        return ""
    move.release()
    if placed.take_back() and move.undo(before):
        return "the update could not be written into the open folder"
    return WRITE_LEFT_PART_WAY


def restore(repo: Path, commit: str) -> str:
    """Put the open folder back on `commit`, a tree saw let in, keeping uncommitted work. Takes the
    open folder and the commit, which must already be in the repository. Returns "" when the folder
    is on it, else a sentence that also names a folder that may have changed. The current branch is
    moved to the commit and HEAD stays attached."""
    repo = Path(repo).resolve()
    gitdir = _git_dir(repo)
    if gitdir is None:
        return "the open folder is not a git checkout"
    if not run_ok(repo, ["cat-file", "-e", f"{commit}^{{commit}}"], context=UNTRUSTED):
        return "saw does not have the tree to put back"
    base = stdout(repo, ["rev-parse", "--verify", "--quiet", "HEAD"], context=UNTRUSTED).strip()
    if not base:
        return "the open folder has no commit to put back from"
    way = changes_in_the_way(repo, commit)
    if way is None:
        return "saw could not tell whether uncommitted work could be kept"
    if way.blocking:
        return "uncommitted work would be overwritten, so the folder was not changed"
    head = _head_text(repo)
    branch = head[len("ref: "):].strip() if head.startswith("ref: ") else None
    keep = frozenset(path.encode() for path in way.carryable)
    before = uncommitted_paths(repo)
    if before is None:
        return "the folder was not changed: its uncommitted work could not be read"
    move = PreparedMove(repo, Checkout(repo, gitdir), base, commit, keep=keep)
    if not move.prepare():
        move.release()
        return "the folder could not be put back"
    if branch and not update_refs(repo, [(branch, commit, base)]):
        move.release()
        return "the open folder changed while saw was putting it back"
    if not (move.apply() and _write_head(gitdir, head if branch else commit)):
        move.release()
        if branch:
            update_refs(repo, [(branch, base, commit)])
        if move.undo(before):
            return "the folder could not be put back"
        return PUT_BACK_LEFT_PART_WAY
    move.release()
    return ""


def _head_text(repo: Path) -> str:
    gitdir = _git_dir(repo)
    return _read(gitdir / "HEAD").strip() if gitdir else ""


def _git_dir(repo: Path) -> "Path | None":
    named = stdout(repo, ["rev-parse", "--path-format=absolute", "--git-dir"], context=UNTRUSTED).strip()
    if not named:
        named = stdout(repo, ["rev-parse", "--path-format=absolute", "--git-dir"], context=SAW_OWNED).strip()
    if not named or "\n" in named:
        return None
    path = Path(named)
    return path if path.is_dir() else None


def _write_head(gitdir: Path, text: str) -> bool:
    if _read(gitdir / "HEAD").strip() == text.strip():
        return True
    temporary = gitdir / "HEAD.saw"
    try:
        temporary.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        os.replace(temporary, gitdir / "HEAD")
    except OSError:
        return False
    return True


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""
