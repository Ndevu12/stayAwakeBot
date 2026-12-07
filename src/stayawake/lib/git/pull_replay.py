#!/usr/bin/env python3
"""Replay `git pull` in a holding copy the way git's own pull runs it: the fetch its run_fetch runs,
then what its cmd_pull does with what was fetched, each step a git command run in the copy."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from stayawake.lib.git import pull_options
from stayawake.lib.git.pull_options import (FETCH, MERGE, REBASE, REBASE_FALSE, REBASE_INTERACTIVE, TABLE,
                                            PullReading, parse_maybe_bool, parse_rebase)
from stayawake.lib.git.run import LOCAL_TIMEOUT, OPERATOR_PUSH, SAW_OWNED, run
from stayawake.utils import pathsafe

UNLISTED = "the pull gives an option git does not list"
UNKNOWN_GIT_VERSION = "the version of git could not be read"
_EMPTY_TREE = {"sha1": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
               "sha256": "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"}
_CLEANUP_MODES = frozenset({"default", "verbatim", "whitespace", "strip", "scissors"})
_AUTOSTASH_KEYS = ("rebase.autostash", "merge.autostash")
_FETCH_HEAD = "FETCH_HEAD"
_LARGEST_FETCH_HEAD = 16 << 20
_NOT_FOR_MERGE = b"\tnot-for-merge\t"
_HEX = frozenset(b"0123456789abcdefABCDEF")

ReadSetting = Callable[[str], "tuple[bool, str | None]"]


@dataclass(frozen=True)
class Copy:
    """The holding copy a pull replays in: its work tree, its git directory, its object format, and
    the `-c` settings each step after the fetch takes."""

    work: Path
    git_dir: Path
    object_format: str
    settings: tuple[str, ...]


class _Stopped(Exception):
    """git's pull stopped before it finished, saying these lines."""

    def __init__(self, *lines: str):
        super().__init__(*lines)
        self.lines = lines


def replay(copy: Copy, args: list[str], read_setting: ReadSetting,
           version: "tuple[int, int, int] | None") -> "tuple[bool, tuple[str, str]] | str":
    """Run a pull in a holding copy the way git's own pull runs. Takes the copy, the pull's arguments,
    a reader of a setting the pull sees that returns whether it is set and its value, and the version
    of git. Returns whether it finished with what it wrote to its output and to its errors, or what a
    replay cannot honour: a kind `pull_options` names, or a sentence."""
    reading = pull_options.read(args)
    if reading is None:
        return False, ("", UNLISTED)
    if version is None:
        return UNKNOWN_GIT_VERSION
    pull = _Pull(copy, reading, read_setting, version, args)
    try:
        return pull.run()
    except _Stopped as stopped:
        return False, pull.said(stopped.lines)


class _Pull:
    """One pull replayed: the copy, its options, the settings it reads, the version of git, and
    what its steps wrote."""

    def __init__(self, copy: Copy, reading: PullReading, read_setting: ReadSetting, version: tuple, args: list[str]):
        self.copy, self.reading, self.read_setting, self.version = copy, reading, read_setting, version
        self.env = {**os.environ, "GIT_REFLOG_ACTION": " ".join(["pull", *args])}
        self.output: list[str] = []
        self.errors: list[str] = []
        self.settings = (*self._autostash_settings(), *copy.settings)

    def run(self) -> "tuple[bool, tuple[str, str]] | str":
        """Run the pull the way git's cmd_pull does. Returns whether it finished and what it wrote,
        or what a replay cannot honour."""
        reading = self.reading
        rebase_autostash = self._switch("rebase.autostash") or False
        pull_autostash = self._switch("pull.autostash") if self._changed_since("pull.autostash") else None
        updates_submodules = self._switch("submodule.recurse")
        if reading.refused:
            raise _Stopped(reading.refused)
        newer = reading.taken_only_after(self.version)
        if newer:
            raise _Stopped(f"error: unknown option `{newer[2:]}'")
        if updates_submodules and reading.value("recurse_submodules") is None:
            return pull_options.UPDATES_SUBMODULES
        cleanup = reading.value("cleanup")
        if cleanup is not None and cleanup not in _CLEANUP_MODES:
            raise _Stopped(f"fatal: Invalid cleanup mode {cleanup}")
        branch = self._current_branch()
        ff = reading.value("ff")
        if ff is None:
            ff = self._configured_ff()
            if reading.value("rebase") is not None and ff == "--ff-only":
                ff = "--ff"
        rebase, rebase_unspecified = reading.value("rebase"), False
        if rebase is None:
            rebase, configured = self._configured_rebase(branch)
            rebase_unspecified = not configured
        if rebase == REBASE_INTERACTIVE:
            return pull_options.RUNS_A_PROGRAM
        self._refuse_an_unfinished_merge()
        orig_head = self._head()
        autostash = reading.value("autostash")
        autostash = pull_autostash if autostash is None else autostash
        fork_point = ""
        if rebase != REBASE_FALSE:
            if self._changed_since("rebase.autostash reaches a fast-forward"):
                autostash = rebase_autostash if autostash is None else autostash
                stashes = autostash
            else:
                stashes = rebase_autostash if autostash is None else autostash
            if not orig_head and self._index_has_entries():
                raise _Stopped("fatal: Updating an unborn branch with changes added to the index.")
            if not stashes:
                self._refuse_uncommitted_work(orig_head)
            fork_point = self._fork_point(branch)
        if not self._fetch():
            return False, self.said()
        if reading.value("dry_run"):
            return True, self.said()
        curr_head = self._head()
        if orig_head and curr_head and orig_head != curr_head:
            self._fast_forward_the_files(orig_head, curr_head)
        heads = self._merge_heads()
        if not heads:
            raise _Stopped(*self._no_candidates(branch, rebase))
        if not orig_head:
            if len(heads) > 1:
                raise _Stopped("fatal: Cannot merge multiple branches into empty head.")
            return self._pull_into_void(heads[0], curr_head)
        if len(heads) > 1 and rebase != REBASE_FALSE:
            raise _Stopped("fatal: Cannot rebase onto multiple branches.")
        if len(heads) > 1 and ff == "--ff-only":
            raise _Stopped("fatal: Cannot fast-forward to multiple branches.")
        can_ff = len(heads) == 1 and self._is_ancestor(orig_head, heads[0])
        divergent = not can_ff and not all(self._is_ancestor(head, orig_head) for head in heads)
        if ff == "--ff-only":
            if divergent:
                raise _Stopped("fatal: Not possible to fast-forward, aborting.")
            rebase = REBASE_FALSE
        counted_as_divergent = divergent if self._changed_since("an up-to-date branch is not divergent") else not can_ff
        if not ff and rebase_unspecified and counted_as_divergent:
            raise _Stopped("fatal: Need to specify how to reconcile divergent branches.")
        if rebase == REBASE_FALSE:
            return self._step(["merge", *reading.handed_to(MERGE, ff=ff, autostash=autostash), "FETCH_HEAD"])
        if can_ff:
            return self._step(["merge", *reading.handed_to(MERGE, ff="--ff-only", autostash=autostash), "FETCH_HEAD"])
        upstream = self._rebase_upstream(curr_head, heads[0], fork_point)
        return self._step(["rebase", *reading.handed_to(REBASE, rebase=rebase, autostash=autostash),
                           "--onto", heads[0], upstream])

    def said(self, lines: tuple[str, ...] = ()) -> tuple[str, str]:
        """Return what the pull wrote to its output and to its errors, with these lines last."""
        return "".join(self.output), "".join(self.errors) + "".join(f"{line}\n" for line in lines)

    def _changed_since(self, change: str) -> bool:
        """Tell whether the version of git has a change the pull table names. Takes the change.
        Returns the answer."""
        return self.version >= TABLE.changed_in[change]

    def _autostash_settings(self) -> list[str]:
        """List the `-c` settings that give the merge and rebase a pull runs the operator's autostash
        settings."""
        settings = []
        for key in _AUTOSTASH_KEYS:
            found, value = self.read_setting(key)
            if found:
                settings += ["-c", key if value is None else f"{key}={value}"]
        return settings

    def _git(self, args: list[str], *, recorded: bool = False):
        """Run a git command in the copy. Takes its arguments and whether what it writes is the
        pull's own. Returns the completed process, or None."""
        done = run(self.copy.work, [*self.settings, *args], env=self.env, context=SAW_OWNED,
                   timeout=LOCAL_TIMEOUT * 5)
        if recorded and done is not None:
            self.output.append(done.stdout or "")
            self.errors.append(done.stderr or "")
        return done

    def _answer(self, args: list[str]) -> "str | None":
        """Run a git command in the copy and read its answer. Takes its arguments. Returns what it
        printed, or None when it did not finish."""
        done = self._git(args)
        return done.stdout.strip() if done is not None and done.returncode == 0 else None

    def _step(self, args: list[str]) -> tuple[bool, tuple[str, str]]:
        """Run a step of the pull in the copy. Takes its arguments. Returns whether it finished and
        what the pull wrote."""
        done = self._git(args, recorded=True)
        return done is not None and done.returncode == 0, self.said()

    def _switch(self, key: str) -> "bool | None":
        """Read a boolean setting the way git's pull does. Takes the key. Returns its value, None when
        unset."""
        found, value = self.read_setting(key)
        if not found:
            return None
        boolean = parse_maybe_bool(value)
        if boolean is None:
            raise _Stopped(f"fatal: bad boolean config value '{value}' for '{key}'")
        return boolean

    def _configured_ff(self) -> "str | None":
        """Read the fast-forward option `pull.ff` names. Returns it, None when unset."""
        found, value = self.read_setting("pull.ff")
        if not found:
            return None
        boolean = parse_maybe_bool(value)
        if boolean is not None:
            return "--ff" if boolean else "--no-ff"
        if value == "only":
            return "--ff-only"
        raise _Stopped(f"fatal: invalid value for 'pull.ff': '{value}'")

    def _configured_rebase(self, branch: "str | None") -> tuple[str, bool]:
        """Read how the branch's settings, then `pull.rebase`, say to rebase. Takes the current
        branch, None when HEAD names none. Returns the rebase mode and whether a setting named it."""
        for key in ([f"branch.{branch}.rebase"] if branch else []) + ["pull.rebase"]:
            found, value = self.read_setting(key)
            if found:
                mode = parse_rebase(value)
                if mode is None:
                    raise _Stopped(f"fatal: invalid value for '{key}': '{value}'")
                return mode, True
        return REBASE_FALSE, False

    def _current_branch(self) -> "str | None":
        """Name the branch HEAD names. Returns it, or None for a detached HEAD."""
        ref = self._answer(["symbolic-ref", "-q", "HEAD"]) or ""
        return ref.removeprefix("refs/heads/") if ref.startswith("refs/heads/") else None

    def _head(self) -> str:
        """Return the commit HEAD names, "" for an unborn branch."""
        return self._answer(["rev-parse", "-q", "--verify", "HEAD"]) or ""

    def _index_has_entries(self) -> bool:
        """Tell whether the copy's index holds any entry."""
        return bool(self._answer(["ls-files", "-z"]))

    def _is_ancestor(self, older: str, newer: str) -> bool:
        """Tell whether one commit is the other or an ancestor of it. Takes both. Returns the answer."""
        done = self._git(["merge-base", "--is-ancestor", older, newer])
        if done is None or done.returncode not in (0, 1):
            raise _Stopped(f"fatal: could not compare {older} with {newer}")
        return done.returncode == 0

    def _refuse_an_unfinished_merge(self) -> None:
        """Stop the way git's pull does when the index holds conflicts or a merge is in progress."""
        done = self._git(["ls-files", "-u", "-z"])
        if done is None or done.returncode != 0:
            raise _Stopped("fatal: the index could not be read")
        if done.stdout:
            raise _Stopped("error: Pulling is not possible because you have unmerged files.",
                           "hint: Fix them up in the work tree, and then use 'git add/rm <file>'",
                           "hint: as appropriate to mark resolution and make a commit.",
                           "fatal: Exiting because of an unresolved conflict.")
        if os.path.exists(self.copy.git_dir / "MERGE_HEAD"):
            raise _Stopped("error: You have not concluded your merge (MERGE_HEAD exists).",
                           "hint: Please, commit your changes before merging.",
                           "fatal: Exiting because of unfinished merge.")

    def _refuse_uncommitted_work(self, head: str) -> None:
        """Stop the way git's pull does before a rebase when the files or the index hold changes.
        Takes the commit HEAD names, "" for none."""
        self._git(["update-index", "-q", "--ignore-submodules", "--refresh"])
        unstaged = self._differs(["diff-files", "--quiet", "--ignore-submodules"])
        uncommitted = self._index_has_entries() and self._differs(
            ["diff-index", "--cached", "--quiet", "--ignore-submodules", head or _EMPTY_TREE[self.copy.object_format],
             "--"])
        lines = ["error: cannot pull with rebase: You have unstaged changes."] if unstaged else []
        if uncommitted:
            lines.append("error: additionally, your index contains uncommitted changes." if unstaged
                         else "error: cannot pull with rebase: Your index contains uncommitted changes.")
        if lines:
            raise _Stopped(*lines, "error: Please commit or stash them.")

    def _differs(self, args: list[str]) -> bool:
        """Run a quiet diff in the copy. Takes its arguments. Returns whether it found a change."""
        done = self._git(args)
        if done is None or done.returncode not in (0, 1):
            raise _Stopped("fatal: the copy's changes could not be read")
        return done.returncode == 1

    def _fork_point(self, branch: "str | None") -> str:
        """Find the fork point of the branch from the remote-tracking branch it pulls. Takes the
        current branch. Returns the commit, "" for none."""
        if branch is None:
            return ""
        reading = self.reading
        if reading.refspecs:
            tracking = tracking_branch(reading.repository or "", reading.refspecs[0])
        else:
            tracking = self._upstream(branch)
        if not tracking:
            return ""
        return self._answer(["merge-base", "--fork-point", tracking, branch]) or ""

    def _upstream(self, branch: str) -> str:
        """Name the remote-tracking branch the current branch pulls, when the pull fetches from the
        branch's own remote. Takes the branch. Returns the ref, "" for none."""
        found, remote = self.read_setting(f"branch.{branch}.remote")
        remote = remote if found and remote else "origin"
        if self.reading.repository is not None and self.reading.repository != remote:
            return ""
        return self._answer(["for-each-ref", "--format=%(upstream)", f"refs/heads/{branch}"]) or ""

    def _fetch(self) -> bool:
        """Fetch the way git's pull runs its fetch. Returns whether the fetch finished."""
        reading = self.reading
        place = [reading.repository, *reading.refspecs] if reading.repository is not None else []
        done = run(self.copy.work, ["fetch", "--update-head-ok", *reading.handed_to(FETCH), *place], env=self.env,
                   context=OPERATOR_PUSH)
        if done is not None:
            self.output.append(done.stdout or "")
            self.errors.append(done.stderr or "")
        return done is not None and done.returncode == 0

    def _fast_forward_the_files(self, before: str, after: str) -> None:
        """Bring the files and index from the commit HEAD named to the one a fetch moved it to, as
        git's pull does. Takes both commits."""
        self.errors.append(f"warning: fetch updated the current branch head.\nfast-forwarding your working tree "
                           f"from\ncommit {before}.\n")
        done = self._git(["read-tree", "-m", "-u", before, after], recorded=True)
        if done is None or done.returncode != 0:
            raise _Stopped("fatal: Cannot fast-forward your working tree.",
                           "After making sure that you saved anything precious from",
                           f"$ git diff {before}", "output, run", "$ git reset --hard", "to recover.")

    def _merge_heads(self) -> list[str]:
        """List the commits FETCH_HEAD marks for merging. Returns them in its order."""
        held = pathsafe.read_regular_no_follow(self.copy.git_dir / _FETCH_HEAD, _LARGEST_FETCH_HEAD)
        if held is None:
            raise _Stopped("fatal: could not open '.git/FETCH_HEAD' for reading")
        size = 64 if self.copy.object_format == "sha256" else 40
        heads = []
        for line in held.split(b"\n"):
            oid = line[:size]
            if len(oid) == size and set(oid) <= _HEX and not line[size:].startswith(_NOT_FOR_MERGE):
                heads.append(oid.decode().lower())
        return heads

    def _no_candidates(self, branch: "str | None", rebase: str) -> tuple[str, ...]:
        """Write git's pull's message for a fetch that brought nothing to merge. Takes the current
        branch and the rebase mode. Returns the lines."""
        reading = self.reading
        rebasing = rebase != REBASE_FALSE
        if reading.refspecs:
            return ("There is no candidate for rebasing against among the refs that you just fetched." if rebasing
                    else "There are no candidates for merging among the refs that you just fetched.",
                    "Generally this means that you provided a wildcard refspec which had no",
                    "matches on the remote end.")
        found, remote = self.read_setting(f"branch.{branch}.remote") if branch else (False, None)
        if reading.repository and branch and (not found or reading.repository != remote):
            return (f"You asked to pull from the remote '{reading.repository}', but did not specify",
                    "a branch. Because this is not the default configured remote",
                    "for your current branch, you must specify a branch on the command line.")
        which = "rebase against" if rebasing else "merge with"
        asking = (f"Please specify which branch you want to {which}.", "See git-pull(1) for details.", "",
                  "    git pull <remote> <branch>", "")
        if branch is None:
            return ("You are not currently on a branch.", *asking)
        found, merged = self.read_setting(f"branch.{branch}.merge")
        if not found:
            remotes = (self._answer(["remote"]) or "").split()
            remote_name = remotes[0] if len(remotes) == 1 else "<remote>"
            return ("There is no tracking information for the current branch.", *asking,
                    "If you wish to set tracking information for this branch you can do so with:", "",
                    f"    git branch --set-upstream-to={remote_name}/<branch> {branch}", "")
        return (f"Your configuration specifies to merge with the ref '{merged}'",
                "from the remote, but no such ref was fetched.")

    def _pull_into_void(self, head: str, curr_head: str) -> tuple[bool, tuple[str, str]]:
        """Start an unborn branch at the fetched commit, keeping what the index and files hold, as
        git's pull does. Takes the commit and the commit HEAD names now, "" for none. Returns whether
        it finished and what the pull wrote."""
        done = self._git(["read-tree", "-m", "-u", _EMPTY_TREE[self.copy.object_format], head], recorded=True)
        if done is None or done.returncode != 0:
            return False, self.said()
        return self._step(["update-ref", "-m", "initial pull", "HEAD", head, curr_head])

    def _rebase_upstream(self, curr_head: str, head: str, fork_point: str) -> str:
        """Choose the upstream git's pull hands its rebase. Takes HEAD, the fetched commit and the
        fork point, "" for none. Returns the commit."""
        if not fork_point:
            return head
        base = self._answer(["merge-base", "--octopus", fork_point, head, curr_head])
        return head if base == fork_point else fork_point


def tracking_branch(repository: str, refspec: str) -> str:
    """Name the remote-tracking branch a pull's refspec maps to, the way git's pull does. Takes the
    repository the pull names and its first refspec. Returns the ref, "" for none."""
    source = (refspec[1:] if refspec.startswith("+") else refspec).split(":", 1)[0]
    if not source or source == "HEAD":
        source = "HEAD"
    elif source.startswith("heads/"):
        source = source[len("heads/"):]
    elif source.startswith("refs/heads/"):
        source = source[len("refs/heads/"):]
    elif source.startswith(("refs/", "tags/", "remotes/")):
        source = ""
    if not source:
        return ""
    return f"refs/heads/{source}" if repository == "." else f"refs/remotes/{repository}/{source}"
