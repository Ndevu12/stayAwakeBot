#!/usr/bin/env python3
"""`saw govern` orchestration — check an incoming git or GitHub update in a holding directory before
the open folder changes.

`prepare` materialises the update outside the open folder (via `lib.git.incoming`), scans only what
arrived with the operator's allowlist, and records the result so `apply` can act on it later. `apply`
makes the open folder match a checked tree, without fetching again. Both return `(payload, exit)`;
the payload is stamped with the schema by the CLI.
"""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import secrets
from pathlib import Path

from stayawake.bots.security import clean_ledger, govern_carried, govern_command, govern_held, govern_status, kept_settings
from stayawake.bots.security.hook_policy import operator_policy
from stayawake.bots.security.models import CLEAN, INFECTED, RESIDUE_VERDICT, ScanReport, ScanResult
from stayawake.bots.security.scanner import joined, scan_target, unreadable
from stayawake.bots.security.found import described
from stayawake.bots.security.sinks.json_sink import _in_plain_words
from stayawake.bots.security.targets.local import LocalRepoTarget
from stayawake.lib.git import (blob_copies, command_line, folder_guard, holding_directory, in_progress, incoming,
                               query, replay, runs_directly, runs_from_the_folder, typed_command)
from stayawake.lib.git.run import SAW_OWNED, UNTRUSTED, stdout, stdout_bytes
from stayawake.lib.git.write import replayed as replayed_writer
from stayawake.lib.git.write.working_tree import bytes_as_written, uncommitted_paths
from stayawake.lib.signing.commits.git_command import fix_commit_signing
from stayawake.utils import exitcodes, folderlock, pathsafe, scratch
from stayawake.utils.pace import DeadlineReached, Pace
from stayawake.utils.progress_events import current
from stayawake.utils.timeutil import now_iso

SCHEMA = 1
_STATE = holding_directory.STATE
_HOLD_WAIT_SECONDS = 30.0
_BUSY = "another saw run is using this holding folder"
(BROUGHT_IN, NOT_BROUGHT_IN, STATE_CHANGED, HELD, FOLDER_MAY_HAVE_CHANGED, NOTHING_TO_APPLY, BUSY,
 HOLDING_UNUSABLE) = ("brought_in", "not_brought_in", "state_changed", "held", "folder_may_have_changed",
                      "nothing_to_apply", "busy", "holding_unusable")
_LEFT_PART_WAY = frozenset({incoming.WRITE_LEFT_PART_WAY, replayed_writer.LEFT_PART_WAY})
REPLAYED = "replayed"
GIT_STOPPED = "git stopped when saw ran the command"
_WHAT_IS_LEFT = {in_progress.MERGE: "the merge", in_progress.REBASE: "the rebase",
                 in_progress.CHERRY_PICK: "the cherry-pick", in_progress.REVERT: "the revert"}
_GITLINK = b"160000"

TOOLS = ("gh", "git")


LEAVE_UNCHANGED = "leave-unchanged"
DECISION_CHOICES = ("run-as-typed", LEAVE_UNCHANGED)

def classify(repo: str, tool: str, args: list[str], environ: dict | None = None) -> tuple[dict, int]:
    """Read a git or gh command line and say what saw's stand-in does with it. Takes the folder it
    runs in, the tool, the arguments without the program name and the environment the command runs
    in. Returns whether it could be read, the subcommand after aliases, the folder it acts on,
    whether it may bring files in, whether saw checks it first, and for a git command saw does not
    check, the settings and environment to run it with."""
    environ = dict(os.environ) if environ is None else environ
    reading = command_line.read(tool, list(args), Path(repo))
    decided = runs_directly.decide(tool, list(args), Path(repo), environ)
    body: dict = {"readable": reading.readable,
                  "subcommand": reading.subcommand,
                  "folder": str(reading.folder) if reading.folder is not None else None,
                  "brings_files": decided == runs_directly.CHECKED,
                  "checked": decided != runs_directly.RUNS_AS_TYPED}
    if not reading.readable:
        body["reason"] = reading.reason
    elif tool == "git" and not body["checked"]:
        overrides = folder_guard.guard(repo, list(args), environ)
        if overrides.refusal:
            body["checked"] = True
            body["reason"] = overrides.refusal
        else:
            body["run_with"] = overrides.run_with()
    return body, exitcodes.CLEAN if reading.readable else exitcodes.INCOMPLETE


def take_command_environment() -> dict:
    """Move the variables that name a command's repository, give it settings or name its template
    out of this process's environment. Returns them, for `prepare`."""
    return typed_command.take_environment(os.environ)


def prepare(repo: str, into: str, tool: str, args: list[str], config: str | None = None, *,
            deadline: float | None = None, environment: dict | None = None,
            brings_no_files: bool = False) -> tuple[dict, int]:
    """Replay a command in a holding copy saw owns and judge what it would write into the open
    folder. Takes the open folder, the holding directory, the tool, the arguments, the config, the
    deadline, the command's environment and whether the stand-in reads the command as one that
    brings no files. Returns the answer and its exit: a passthrough, a scan, a reason with a
    decision, or busy when another run holds the holding directory past the wait."""
    holding_refusal = holding_directory.in_a_repository(Path(into)) or holding_directory.holds_other_files(Path(into))
    with contextlib.ExitStack() as hold:
        if not holding_refusal:
            try:
                Path(into).mkdir(parents=True, exist_ok=True)
                hold.enter_context(folderlock.held(Path(into), wait=_HOLD_WAIT_SECONDS))
            except folderlock.Busy:
                return {"reason": _BUSY, "outcome": BUSY, "decision": _decision(repo)}, exitcodes.INCOMPLETE
            except OSError as error:
                return _unchecked(repo, f"the holding directory could not be used: {error.strerror or error}")
        return _prepare_held(repo, into, holding_refusal, tool, args, config, deadline, environment,
                             brings_no_files)


def _prepare_held(repo: str, into: str, holding_refusal: str, tool: str, args: list[str], config: str | None,
                  deadline: float | None, environment: dict | None, brings_no_files: bool) -> tuple[dict, int]:
    """Prepare while holding the holding directory, or without it when it cannot be used. Takes what
    `prepare` takes and the refusal of the holding directory, "" for none. Returns what `prepare`
    returns."""
    if not holding_refusal:
        holding_directory.clear(Path(into))
    command = typed_command.TypedCommand("", ())
    if tool == "gh":
        if not runs_directly.gh_brings_files(list(args)):
            return _unchecked(repo, replay.NOT_REPLAYED)
    else:
        read = typed_command.read(list(args), environment)
        if isinstance(read, str):
            return _unchecked(repo, read)
        command = read
        before = govern_command.before_replay(Path(repo), command, brings_no_files)
        if before is not None:
            return _answered_before_replay(repo, before, config, deadline)
    govern_status.write(repo, "checking", step="checking the incoming update")
    current().step("materialise", "checking the incoming update")
    location = replay.locate(Path(repo), command)
    if isinstance(location, str):
        return _unchecked(repo, location)
    refused = holding_refusal or holding_directory.overlaps(Path(into), [place for place in (
        location.folder, location.work_tree, location.git_dir, location.common_dir) if place is not None])
    if refused:
        return _unchecked(repo, refused)
    holding = replay.reproduce(location, Path(into), command, with_files=command.sub != "fetch")
    if isinstance(holding, str):
        return _unchecked(repo, holding)
    signing = fix_commit_signing(location.folder_repository or Path(repo))
    result = replay.replay(holding, command, signing, list(args) if tool == "gh" else None)
    if isinstance(result, str):
        return _unchecked(repo, result)
    left = _left_in_progress(result, command)
    if left is not None:
        return _judge_arrived(repo, into, left, config, deadline, result.output)
    if _refused_by_git(result):
        return _git_refused(repo, result)
    if not result.finished and result.changes_nothing_but_refs and not result.refs:
        return _unchecked(repo, GIT_STOPPED + (f": {result.said}" if result.said else ""))
    return _judge_replayed(repo, into, result, config, deadline)


def _answered_before_replay(repo: str, before: "govern_command.Answer", config: str | None,
                            deadline: float | None) -> tuple[dict, int]:
    """Turn an answer given before a replay into prepare's answer. Takes the open folder, the
    answer, the config and the deadline. Returns the answer and its exit."""
    if before.kind == govern_command.PASSTHROUGH:
        return {"passthrough": True, "reason": before.reason}, exitcodes.CLEAN
    if before.kind == govern_command.CONTINUES_A_REBASE:
        return _continuing_a_rebase(repo, config, deadline)
    if before.kind == govern_command.ASKS:
        answer, code = _unchecked(repo, before.reason)
        return {**answer, "checked": True}, code
    return _unchecked(repo, before.reason, before.created)


def _left_in_progress(result: "replay.Replayed", command: "typed_command.TypedCommand"
                      ) -> "incoming.Arrived | str | None":
    """Describe what the replay left in progress, to carry into the folder. Takes what the replay
    changed and the command. Returns what arrived, a sentence saying why it cannot be described, or
    None for nothing to carry."""
    holding = result.holding
    if not result.state_left or not holding.location.writable:
        return None
    return incoming.arrived_in_progress(holding.work, holding.bare, holding.base, command.sub or "gh",
                                        result.finished)


def _refused_by_git(result: "replay.Replayed") -> bool:
    """Tell whether git refused the command and changed nothing, in a copy that holds every
    operation state the folder holds. Takes what the replay changed. Returns the answer."""
    return (not result.finished and result.exit_code is not None and result.exit_code > 0 and result.unchanged
            and result.holding.holds_the_operation_state)


def _git_refused(repo: str, result: "replay.Replayed") -> tuple[dict, int]:
    """Answer a command git refused with what git said and the code it ended with. Takes the open
    folder and what the replay changed. Returns the answer and INCOMPLETE."""
    reason = GIT_STOPPED + (f": {result.said}" if result.said else "")
    govern_status.write(repo, "finished", reasons=[reason])
    return {"reason": reason, "checked": True, "refused": {"exit": result.exit_code},
            "output": {"stdout": result.output[0], "stderr": result.output[1]},
            "decision": {"choices": [LEAVE_UNCHANGED]}}, exitcodes.INCOMPLETE


def _folder_holds(holding: "replay.Holding", paths: list[str], let_in_commit: str
                  ) -> dict[str, set[tuple[str, str]]]:
    """Read the content the folder holds at each path in its own files now, and in the tree saw last
    let into it. Takes the holding copy, the paths and that commit, "" for none. Returns each
    path's (mode, blob id) pairs."""
    holds: dict[str, set[tuple[str, str]]] = {}
    sources = [(holding.bare, holding.files_before)] if holding.location.writable else []
    sources += [(holding.bare, let_in_commit)] if let_in_commit else []
    for where, tree in sources:
        listed = stdout_bytes(where, ["ls-tree", "-r", "-z", tree, "--", *paths], context=SAW_OWNED) or b""
        for record in listed.split(b"\0"):
            info, _, path = record.partition(b"\t")
            parts = info.split(b" ")
            if path and len(parts) == 3:
                holds.setdefault(os.fsdecode(path), set()).add((parts[0].decode(), parts[2].decode()))
    return holds


def _new_staged(result: "replay.Replayed", let_in: set, let_in_commit: str) -> list[tuple[str, str, str]]:
    """List the index entries a replayed command stages whose content and mode the folder does not
    hold and saw has not let in. Takes what the replay changed, the (path, mode, blob) contents saw
    let in and the tree it last let in, "" for none. Returns each (path, mode, blob)."""
    holds = _folder_holds(result.holding, [rel for rel, _before, _after in result.index], let_in_commit)
    written = {rel: (mode, oid) for rel, mode, oid in result.files}
    staged = []
    for rel, before, after in result.index:
        for mode, oid, stage in after:
            content = (mode.decode(), oid.decode())
            if ((mode, oid, stage) in before or mode == _GITLINK or content in holds.get(rel, set())
                    or written.get(rel) == content or (rel, *content) in let_in):
                continue
            staged.append((rel, *content))
    return list(dict.fromkeys(staged))


def _judge_replayed(repo: str, into: str, result: "replay.Replayed", config: str | None,
                    deadline: float | None) -> tuple[dict, int]:
    """Scan what a replayed command writes and stages, in the form it will be written, and answer: ready to
    write, held, or a reason with a decision. Takes the open folder, the holding directory, what
    the replay changed, the config and the deadline. Returns the answer and its exit."""
    holding = result.holding
    location = holding.location
    own = location.folder_repository
    writer = own or holding.work
    written_files = [(rel, mode, oid) for rel, mode, oid in result.files if mode]
    let_in = clean_ledger.blobs_let_in(own, config) if own is not None else set()
    let_in_commit = (clean_ledger.let_in_commit(own, config) or "") if own is not None else ""
    judged = tuple(rel for rel, mode, oid in written_files if (rel, mode, oid) not in let_in)
    staged = _new_staged(result, let_in, let_in_commit)
    current().step("scan", "scanning what arrived")
    govern_status.write(repo, "checking", step="scanning what arrived")
    try:
        as_written = bytes_as_written(writer, result.files_after,
                                      [os.fsencode(rel) for rel, _mode, _oid in written_files],
                                      holding.bare / "objects") if written_files else {}
        if as_written is None:
            return _unchecked(repo, "the files the command writes could not be read")
        landing = blob_copies.copy_out_as_written(writer, holding.work, result.files_after, judged,
                                                  "the files an update brought in",
                                                  tuple((rel, oid) for rel, _mode, oid in staged))
        landed = tuple(dict.fromkeys((*judged, *(rel for rel, _mode, _oid in staged))))
        payload, code, already_there = _scan_arrived(holding.work, landing, landed, config, let_in_commit, deadline,
                                                     (), own)
    except DeadlineReached:
        return _unchecked(repo, "the check did not finish before its deadline")
    except ValueError as exc:
        return _unchecked(repo, str(exc) or "the check could not use your config")
    except OSError:
        return _unchecked(repo, "the check could not finish")
    verdict = _verdict(payload) or "incomplete"
    current().step("verdict", "verdict: %s" % verdict)
    scanned_clean = code == exitcodes.CLEAN and verdict in {CLEAN, RESIDUE_VERDICT}
    top = location.work_tree or holding.work
    runs = runs_from_the_folder.run_on_arrival(
        writer, tuple(rel for rel, _mode, _oid in written_files),
        lambda rel: pathsafe.read_regular_no_follow(top / rel, 1 << 20),
        lambda rel: as_written.get(os.fsencode(rel)))
    asks = scanned_clean and (runs is None or bool(runs))
    writable = location.writable and result.finished and not result.state_left
    moved_to = _moved_to(result)
    answer: dict = {"scan": payload}
    if already_there:
        answer["pre_existing"] = already_there
    findings = (payload.get("results") or [{}])[0].get("findings") or []
    steps = govern_held.next_steps(verdict, findings, already_there, moved_to, can_let_in=writable)
    if asks:
        steps.append(f"The update changes {', '.join(runs or ('the folder git runs hooks from',))}, which git "
                     "or a hook manager runs as a hook in this folder. Check it, then let it in.")
    if steps:
        answer["next_steps"] = steps
    if not writable:
        return _checked_and_not_written(repo, result, answer, code, verdict, scanned_clean)
    releasable = scanned_clean and not asks
    strictly_clean = code == exitcodes.CLEAN and verdict == CLEAN and not already_there
    judged_now = set(written_files) | set(staged)
    whole = scanned_clean and moved_to and _judged_whole(holding.bare, moved_to, judged_now | let_in, let_in_commit)
    applied_mark = clean_ledger.clean_key(moved_to, config) if whole else None
    blobs = [list(content) for content in dict.fromkeys([*written_files, *staged])]
    answer["state_id"] = _write_replayed_state(Path(into), result, releasable, verdict, asks, {
        "clean_mark": applied_mark if strictly_clean else None, "applied_mark": applied_mark,
        "written": {os.fsdecode(name): hashlib.sha256(data).hexdigest() for name, data in as_written.items()},
        "let_in": blobs, "policy": clean_ledger.policy_digest(config), "moved_to": moved_to})
    if releasable:
        govern_status.write(repo, "checking", verdict=verdict, step="checked; ready to apply")
        return {**answer, "output": {"stdout": result.output[0], "stderr": result.output[1]}}, code
    govern_status.write(repo, "held", verdict=verdict,
                        reasons=["the update was not applied; the open folder is unchanged"])
    if asks or verdict in govern_held.HELD_VERDICTS:
        answer["decision"] = govern_held.decision(repo, into, moved_to or result.files_after, verdict)
    else:
        answer["decision"] = _unchecked(repo, "")[0]["decision"]
    return answer, code


def _checked_and_not_written(repo: str, result: "replay.Replayed", answer: dict, code: int, verdict: str,
                             clean: bool) -> tuple[dict, int]:
    """Answer a judged command saw does not write into the folder itself: held with no way to let it
    in when the check found something, else the decision to run it as typed. Takes the open folder, what the replay
    changed, the answer this far, the scan's exit, the verdict and whether the scan was clean.
    Returns the answer and an exit that is never a success."""
    if verdict in govern_held.HELD_VERDICTS:
        govern_status.write(repo, "held", verdict=verdict,
                            reasons=["the command did not run; the folder is unchanged"])
        return answer, exitcodes.INCOMPLETE if code == exitcodes.CLEAN else code
    if not result.finished:
        reason = GIT_STOPPED + (f": {result.said}" if result.said else "")
    elif clean:
        reason = "saw checked what the command writes, but cannot write it into this folder itself"
    else:
        reason = "the check could not finish"
    unchecked, unchecked_code = _unchecked(repo, reason)
    return {**answer, **unchecked}, unchecked_code


def _moved_to(result: "replay.Replayed") -> str:
    """Name the commit HEAD moves to, when the command moves it. Takes what the replay changed.
    Returns the commit, or ""."""
    holding = result.holding
    after = stdout(holding.bare, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], context=SAW_OWNED).strip()
    return after if after and after != holding.base else ""


def _judged_whole(bare: Path, commit: str, judged: set, let_in_commit: str) -> bool:
    """Tell whether every entry of a commit's tree was judged: each file scanned by this check, let
    in before, or held in the tree saw last let in at the same path with the same mode, and each
    submodule link held in that tree at the same path. Takes the holding git directory, the commit,
    the (path, mode, blob) contents judged and that tree's commit, "" for none. Returns the
    answer."""
    def files(tree: str) -> "set[tuple[str, str, str]] | None":
        listed = stdout_bytes(bare, ["ls-tree", "-r", "-z", tree], context=SAW_OWNED)
        if listed is None:
            return None
        found = set()
        for record in listed.split(b"\0"):
            info, _, path = record.partition(b"\t")
            parts = info.split(b" ")
            if path and len(parts) == 3 and (parts[1] == b"blob" or parts[0] == _GITLINK):
                found.add((os.fsdecode(path), parts[0].decode(), parts[2].decode()))
        return found
    wanted = files(commit)
    before = files(let_in_commit) if let_in_commit else set()
    scanned = {content for content in judged if content[1] != _GITLINK.decode()}
    return wanted is not None and before is not None and wanted <= scanned | before


def _write_replayed_state(into: Path, result: "replay.Replayed", releasable: bool, verdict: str, asks: bool,
                          judged: dict) -> str:
    """Record a judged replay for `apply` to write. Takes the holding directory, what the replay
    changed, whether it may be written, the verdict, whether it asks first, and what the judgement
    adds. Returns the id of the recorded state."""
    state_id = secrets.token_hex(16)
    holding = result.holding
    top = holding.location.work_tree or holding.work

    def entries(found) -> list:
        return [[part.decode() for part in entry] for entry in found]
    body = {"schema": SCHEMA, "state_id": state_id, "mode": REPLAYED, "releasable": releasable,
            "commit": judged.get("moved_to") or result.files_after,
            "paths": [rel for rel, mode, _oid in result.files if mode],
            "verdict": verdict, "asks": asks, "top": str(top), "git_dir": str(holding.location.git_dir),
            "holding": str(holding.bare), "files_after": result.files_after,
            "files": [list(entry) for entry in result.files],
            "before": {rel: replayed_writer.state_of(top / rel) for rel, _mode, _oid in result.files},
            "index": [[rel, entries(before), entries(after)] for rel, before, after in result.index],
            "refs": [list(entry) for entry in result.refs], "head_before": holding.head,
            "head_after": result.head, "state_removed": list(result.state_removed),
            "stash_log": result.stash_log.hex() if result.stash_log is not None else None,
            "base": holding.base, "pseudo_refs": [list(entry) for entry in result.pseudo_refs],
            "fetch_head": result.fetch_head.hex() if result.fetch_head is not None else None, **judged}
    path = Path(into) / _STATE
    temporary = Path(into) / holding_directory.STATE_BEING_WRITTEN
    temporary.write_text(json.dumps(body), encoding="utf-8")
    temporary.replace(path)
    return state_id


def _judge_arrived(repo: str, into: str, arrived: "incoming.Arrived | str", config: str | None,
                   deadline: float | None, said: tuple[str, str] = ("", "")) -> tuple[dict, int]:
    """Scan what a command that left an operation in progress brings and answer the way a carried
    stop is answered. Takes the open folder, the holding directory, what arrived, the config, the
    deadline and what git wrote to its output and errors. Returns the answer and its exit."""
    if isinstance(arrived, str):
        return _unchecked(repo, arrived)
    current().step("scan", "scanning what arrived")
    govern_status.write(repo, "checking", step="scanning what arrived")
    try:
        landing = blob_copies.copy_out_as_written(Path(repo).resolve(), arrived.root, _files_at(arrived),
                                                  arrived.paths, "the files an update brought in")
        sides = tuple((blob_copies.copy_out_as_written(Path(repo).resolve(), arrived.root, commit, names,
                                                       "the files an update brings, as one side has them"), names)
                      for commit, names in arrived.versions)
        let_in_commit = clean_ledger.let_in_commit(Path(repo).resolve(), config) or ""
        top = stdout(Path(repo), ["rev-parse", "--show-toplevel"], context=UNTRUSTED).strip()
        payload, code, already_there = _scan_arrived(arrived.root, landing, arrived.paths, config,
                                                     let_in_commit, deadline, sides, Path(top) if top else None)
    except DeadlineReached:
        return _unchecked(repo, "the check did not finish before its deadline")
    except ValueError as exc:
        return _unchecked(repo, str(exc) or "the check could not use your config")
    except OSError:
        return _unchecked(repo, "the check could not finish")
    verdict = _verdict(payload) or "incomplete"
    current().step("verdict", "verdict: %s" % verdict)
    scanned_clean = code == exitcodes.CLEAN and _verdict(payload) in {CLEAN, RESIDUE_VERDICT}
    if arrived.mode == incoming.UNCARRIED or (arrived.stopped and code == exitcodes.INCOMPLETE):
        left_out = dataclasses.replace(arrived, mode=incoming.UNCARRIED, stopped=None,
                                       left_out=arrived.left_out or _cannot_carry(arrived.stopped))
        return _checked_and_left_out(repo, into, left_out, payload, code, already_there, scanned_clean)
    strictly_clean = code == exitcodes.CLEAN and _verdict(payload) == CLEAN and not already_there
    lands_whole = arrived.stopped is None
    applied_mark = clean_ledger.clean_key(arrived.commit, config) if scanned_clean and lands_whole else None
    clean_mark = applied_mark if strictly_clean else None
    hooks = query.hook_files(Path(repo), arrived.paths)
    asks = scanned_clean and (hooks is None or bool(hooks))
    releasable = scanned_clean and not asks
    if releasable:
        govern_status.write(repo, "checking", verdict=verdict, step="checked; ready to apply")
    else:
        govern_status.write(repo, "held", verdict=verdict,
                            reasons=["the update was not applied; the open folder is unchanged"])
    state_id = _write_state(Path(into), arrived, releasable, clean_mark, applied_mark, verdict,
                            dict(landing.digests), asks)
    answer: dict = {"scan": payload, "state_id": state_id}
    if already_there:
        answer["pre_existing"] = already_there
    findings = (payload.get("results") or [{}])[0].get("findings") or []
    steps = govern_held.next_steps(verdict, findings, already_there, arrived.commit)
    if arrived.stopped:
        if arrived.stopped.conflicts:
            answer["conflicts"] = list(arrived.stopped.conflicts)
        steps.append(_what_is_left(arrived.stopped, in_the_folder=False))
    if asks:
        steps.append(f"The update changes {', '.join(hooks or ('the folder git runs hooks from',))}, which "
                     f"git runs as a hook in this folder. Check it, then let {arrived.commit[:12]} in.")
    if steps:
        answer["next_steps"] = steps
    if releasable:
        answer["output"] = {"stdout": said[0], "stderr": said[1]}
    if not releasable and (asks or verdict in govern_held.HELD_VERDICTS):
        answer["decision"] = govern_held.decision(repo, into, arrived.commit, verdict)
    elif not releasable:
        answer["decision"] = _unchecked(repo, "")[0]["decision"]
    return answer, code


def _cannot_carry(stopped: "in_progress.Stopped | None") -> str:
    """Say why a stop stays out of the folder. Takes the stop. Returns the sentence."""
    return in_progress.CANNOT_CARRY if stopped is None or stopped.conflicts else in_progress.CANNOT_CARRY_IN_PROGRESS


def _what_is_left(stopped: "in_progress.Stopped", *, in_the_folder: bool) -> str:
    """Say what the command leaves in progress and the git command that finishes it. Takes the stop
    and whether it is in the folder now. Returns the sentence."""
    finish = in_progress.FINISH_COMMAND[stopped.operation]
    if stopped.conflicts:
        left, then = f"stops for conflicts in {_listed(stopped.conflicts)}", f"resolve them, then run `{finish}`"
    elif stopped.operation == in_progress.STAGED:
        left, then = "stages its changes without committing them", f"run `{finish}` to commit them"
    else:
        left, then = f"stops before committing {_WHAT_IS_LEFT[stopped.operation]}", f"run `{finish}` to finish it"
    if in_the_folder:
        return f"The update is in the folder and {left}. {then[:1].upper()}{then[1:]}."
    return f"The update {left}. Once it is in the folder, {then}."


def _checked_and_left_out(repo: str, into: str, arrived: "incoming.Arrived", payload: dict, code: int,
                          already_there: list[dict], clean: bool) -> tuple[dict, int]:
    """Answer a checked update whose conflicts cannot be brought into the folder: a clean one with
    the decision of an update that cannot be checked, or for a pull the command that brings in the
    checked commit with no other choice than leaving the folder, and any other held with no way to
    let it in. Takes the open folder, the holding directory, what arrived, the scan, its exit, the
    findings the folder already had and whether the scan was clean. Returns the answer and an exit
    that is never a success."""
    verdict = _verdict(payload) or "incomplete"
    _write_state(Path(into), arrived, False, verdict=verdict)
    if clean and arrived.bring_in:
        answer, unchecked_code = _unchecked(repo, arrived.left_out)
        answer["decision"] = {"choices": [LEAVE_UNCHANGED]}
        step = f"To bring in exactly the commit saw checked, run `git {' '.join(arrived.bring_in)}`."
        return {"scan": payload, **answer, "next_steps": [step]}, unchecked_code
    if clean:
        answer, unchecked_code = _unchecked(repo, arrived.left_out)
        return {"scan": payload, **answer}, unchecked_code
    govern_status.write(repo, "held", verdict=verdict,
                        reasons=["the update was not applied; the open folder is unchanged"])
    findings = (payload.get("results") or [{}])[0].get("findings") or []
    steps = govern_held.next_steps(verdict, findings, already_there, arrived.commit, can_let_in=False)
    steps.append(f"{arrived.left_out[:1].upper()}{arrived.left_out[1:]}.")
    answer: dict = {"scan": payload, "next_steps": steps}
    if already_there:
        answer["pre_existing"] = already_there
    return answer, exitcodes.INCOMPLETE if code == exitcodes.CLEAN else code


def _unchecked(repo: str, reason: str, created: str | None = None) -> tuple[dict, int]:
    """Answer an update saw could not check, leaving the decision to the user. Takes the open folder,
    the reason and the folder the command creates, when it creates one. Returns the payload, whose
    scan afterwards covers the created folder or else the open one, and INCOMPLETE."""
    govern_status.write(repo, "finished", reasons=[reason])
    scanned = Path(repo) / created if created else Path(repo)
    decision = {"choices": list(DECISION_CHOICES), "scan_after": ["saw", "scan", str(scanned)]}
    return {"reason": reason, "decision": decision}, exitcodes.INCOMPLETE


def _decision(repo: str) -> dict:
    """Return the choices left to the user for an update saw did not check. Takes the open folder."""
    return {"choices": list(DECISION_CHOICES), "scan_after": ["saw", "scan", str(repo)]}


def apply(repo: str, into: str, accept: str | None = None, confirm: str | None = None,
          expect: str | None = None) -> tuple[dict, int]:
    """Make the open folder match the checked tree, without fetching again. Takes the open folder,
    the holding directory, the accepted commit, the typed confirmation and the id of the state the
    caller's prepare recorded. Returns whether it was applied, the outcome, the reason when not, and
    the exit."""
    refused = holding_directory.in_a_repository(Path(into)) or holding_directory.holds_other_files(Path(into))
    if refused:
        return _applied(False, refused, HOLDING_UNUSABLE)
    state = _read_state(Path(into)) if Path(into).is_dir() else None
    if state is None:
        return _applied(False, "there is no checked update to apply", NOTHING_TO_APPLY)
    if expect is not None and state.get("state_id") != expect:
        return _replaced()
    with contextlib.ExitStack() as hold:
        try:
            hold.enter_context(folderlock.held(Path(into), wait=_HOLD_WAIT_SECONDS))
        except folderlock.Busy:
            return _applied(False, _BUSY, BUSY)
        except OSError as error:
            return _applied(False, f"the holding directory could not be used: {error.strerror or error}",
                            HOLDING_UNUSABLE)
        kept_before = kept_settings.kept_before(repo)
        try:
            body, code = _apply_held(repo, into, accept, confirm, expect)
        except OSError as error:
            return _not_brought_in(repo, f"the update could not be written: {error.strerror or error}",
                                   may_have_changed=True)
        if body.get("applied"):
            kept_settings.keep_after_a_governed_change(repo, kept_before)
        return body, code


def _replaced() -> tuple[dict, int]:
    """Answer an apply whose released update another check replaced. Returns the answer."""
    return _applied(False, "the checked update changed after it was released, so it was not applied",
                    STATE_CHANGED)


def _not_brought_in(repo: str, reason: str, *, may_have_changed: bool = False) -> tuple[dict, int]:
    """Answer an apply that did not bring the update in, with the code that matches the folder:
    `not_brought_in` when the writer left it unchanged, else `folder_may_have_changed` and where it
    is. Takes the open folder, the reason and whether the folder may have changed whatever the
    reason. Returns the answer."""
    if not may_have_changed and reason not in _LEFT_PART_WAY:
        govern_status.write(repo, "finished", reasons=[reason])
        return _applied(False, reason, NOT_BROUGHT_IN)
    matches = interrupted_apply(repo) or "neither"
    govern_status.write(repo, "finished", reasons=[reason])
    body, code = _applied(False, reason, FOLDER_MAY_HAVE_CHANGED)
    body["matches"] = matches
    return body, code


def _apply_held(repo: str, into: str, accept: str | None, confirm: str | None,
                expect: str | None) -> tuple[dict, int]:
    """Apply while holding the holding folder. Takes what `apply` takes. Returns what it returns."""
    matches = interrupted_apply(repo)
    if matches is not None:
        govern_status.write(repo, "finished", reasons=["an earlier apply of this folder was interrupted"])
        body, code = _applied(False, "an earlier apply of this folder was interrupted, so the folder may "
                                     "have changed", FOLDER_MAY_HAVE_CHANGED)
        body["matches"] = matches
        return body, code
    state = _read_state(Path(into))
    if state is None:
        return _applied(False, "there is no checked update to apply", NOTHING_TO_APPLY)
    refused = holding_directory.overlaps(Path(into), [Path(state[key]) for key in ("top", "git_dir")
                                                      if isinstance(state.get(key), str)])
    if refused:
        return _applied(False, refused, HOLDING_UNUSABLE)
    if expect is not None and state.get("state_id") != expect:
        return _replaced()
    if state.get("mode") == incoming.UNCARRIED:
        return _applied(False, state.get("left_out") or in_progress.CANNOT_CARRY, NOT_BROUGHT_IN)
    accepted_verdict = None
    if not state.get("releasable"):
        refused = _refuse_let_in(repo, state, accept, confirm)
        if refused:
            return _applied(False, refused, HELD)
        accepted_verdict = state.get("verdict") if state.get("verdict") in govern_held.HELD_VERDICTS else None
    if state.get("mode") == REPLAYED:
        return _apply_replayed(repo, into, state, accepted_verdict)
    try:
        stopped = state.get("stopped")
        arrived = incoming.Arrived(
            root=Path(state["root"]), paths=tuple(state["paths"]), mode=state["mode"],
            commit=state["commit"], base=state["base"], head=state["head"],
            refs=tuple(tuple(item) for item in state["refs"]),
            written=tuple((state.get("written") or {}).items()),
            stopped=in_progress.Stopped.from_record(stopped) if stopped else None,
            finished=bool(state.get("finished")))
    except (KeyError, TypeError):
        return _applied(False, "the checked update could not be read", NOT_BROUGHT_IN)
    current().step("apply", "applying the checked update")
    govern_status.write(repo, "checking", step="applying the checked update",
                        applying={"base": arrived.base, "commit": arrived.commit,
                                  "paths": list(arrived.paths)})
    reason = incoming.apply(Path(repo), Path(into), arrived)
    if reason:
        return _not_brought_in(repo, reason)
    if arrived.stopped:
        return _left_in_the_folder(repo, state, arrived, accepted_verdict)
    if accepted_verdict:
        clean_ledger.remember_accepted(Path(repo), state["commit"], accepted_verdict)
        govern_status.write(repo, "applied", verdict=accepted_verdict,
                            reasons=[f"you let in an update saw found {accepted_verdict}"])
    else:
        if state.get("clean_mark"):
            clean_ledger.remember(Path(repo), state["clean_mark"])  # strictly-clean scan cache
        if state.get("applied_mark"):
            clean_ledger.remember_applied(Path(repo), state["applied_mark"])  # clean or residue
        govern_status.write(repo, "applied", verdict=state.get("verdict"))
    return _applied(True, "", BROUGHT_IN)


def interrupted_apply(repo: str) -> str | None:
    """Say where the open folder is after an apply that did not finish. Takes the open folder.
    Returns `base`, `update` or `neither`, or none."""
    record = govern_status.read(repo)
    if not (record and record.get("phase") == "checking" and isinstance(record.get("applying"), dict)):
        return None
    applying = record["applying"]
    head = stdout(Path(repo), ["rev-parse", "--verify", "--quiet", "HEAD"], context=UNTRUSTED).strip()
    differing = _paths_between(Path(repo), applying.get("base"), applying.get("commit"))
    changed = uncommitted_paths(Path(repo))
    if differing is None or changed is None:
        return "neither"
    recorded = {os.fsencode(path) for path in applying.get("paths") or []}
    touched = any(path in differing or path in recorded for path in changed)
    if not touched and head == applying.get("commit"):
        return "update"
    if not touched and head == applying.get("base"):
        return "base"
    return "neither"


def _apply_replayed(repo: str, into: str, state: dict, accepted_verdict: str | None) -> tuple[dict, int]:
    """Write a judged replay into the folder with saw's writers. Takes the open folder, the holding
    directory, the recorded judgement and the verdict the user let in, if any. Returns whether it
    was written, the reason when not, and the exit."""
    try:
        def entries(found) -> tuple:
            return tuple(tuple(entry) for entry in found)
        written = replayed_writer.Written(
            top=Path(state["top"]), git_dir=Path(state["git_dir"]), holding=Path(state["holding"]),
            files_after=state["files_after"], files=tuple(tuple(entry) for entry in state["files"]),
            before=dict(state["before"]), digests=dict(state["written"]),
            index=tuple((rel, entries(before), entries(after)) for rel, before, after in state["index"]),
            refs=tuple(tuple(entry) for entry in state["refs"]), head_before=state["head_before"],
            head_after=state["head_after"], state_removed=tuple(state["state_removed"]),
            stash_log=bytes.fromhex(state["stash_log"]) if state.get("stash_log") else None, base=state["base"],
            pseudo_refs=tuple(tuple(entry) for entry in state.get("pseudo_refs") or ()),
            fetch_head=bytes.fromhex(state["fetch_head"]) if state.get("fetch_head") is not None else None)
    except (KeyError, TypeError, ValueError):
        return _applied(False, "the checked update could not be read", NOT_BROUGHT_IN)
    incoming.claim(into)
    current().step("apply", "applying the checked update")
    govern_status.write(repo, "checking", step="applying the checked update",
                        applying={"base": state["base"], "commit": state["commit"],
                                  "paths": [entry[0] for entry in written.files]})
    reason = replayed_writer.write(written)
    if reason:
        return _not_brought_in(repo, reason)
    if accepted_verdict:
        clean_ledger.remember_accepted(written.top, state.get("moved_to") or state["commit"], accepted_verdict)
        govern_status.write(repo, "applied", verdict=accepted_verdict,
                            reasons=[f"you let in an update saw found {accepted_verdict}"])
    else:
        if state.get("clean_mark"):
            clean_ledger.remember(written.top, state["clean_mark"])
        if state.get("applied_mark"):
            clean_ledger.remember_applied(written.top, state["applied_mark"])
        clean_ledger.remember_blobs(written.top, state.get("let_in") or [], state.get("policy") or "")
        govern_status.write(repo, "applied", verdict=state.get("verdict"))
    return _applied(True, "", BROUGHT_IN)


def _files_at(arrived: "incoming.Arrived") -> str:
    """Name the commit or tree that holds the files an update leaves in the folder. Takes what
    arrived. Returns the landed tree of a stop for conflicts, else the commit the update brought."""
    return arrived.stopped.landed if arrived.stopped else arrived.commit


def _left_in_the_folder(repo: str, state: dict, arrived: "incoming.Arrived",
                        accepted_verdict: str | None) -> tuple[dict, int]:
    """Answer an update now in the folder with an operation left in progress. Takes the open
    folder, the recorded check, what arrived and the verdict the user let in, if any. Returns the
    answer and its exit."""
    stopped = arrived.stopped
    step = _what_is_left(stopped, in_the_folder=True)
    reasons = [step]
    if stopped.operation == in_progress.REBASE and not govern_carried.remember(repo, stopped.incoming, stopped.picks):
        reasons.append("the rebase brought in could not be recorded")
    if accepted_verdict:
        clean_ledger.remember_accepted(Path(repo), state["commit"], accepted_verdict)
        reasons.append(f"you let in an update saw found {accepted_verdict}")
    govern_status.write(repo, "applied", verdict=state.get("verdict"), reasons=reasons)
    answer: dict = {"applied": True, "outcome": BROUGHT_IN, "next_steps": [step]}
    if stopped.conflicts:
        answer["conflicts"] = list(stopped.conflicts)
    return answer, exitcodes.CLEAN if arrived.finished else exitcodes.INCOMPLETE


def _continuing_a_rebase(repo: str, config: str | None, deadline: float | None) -> tuple[dict, int]:
    """Answer continuing a rebase in progress in the open folder. A rebase saw carried in runs as
    typed when what is left is what saw checked, or when a check of each commit left finds nothing,
    and any other rest is held with leaving the folder the one choice. A rebase saw did not carry
    in gets the answer starting it would get. Takes the open folder, the operator config and the
    deadline. Returns the answer and its exit."""
    left = incoming.rebase_left(Path(repo))
    if left is None:
        return {"passthrough": True, "reason": "the command brings no files in"}, exitcodes.CLEAN
    if isinstance(left, str):
        return _unchecked(repo, left)
    onto, picks, only_picks = left
    carried_here = govern_carried.carried_onto(repo) == onto
    if not only_picks:
        if not carried_here:
            return _unchecked(repo, replay.RUNS_OTHER_COMMANDS)
        return _rebase_held(repo, "the rest of this rebase cannot be checked", {}, exitcodes.INCOMPLETE, [])
    if carried_here and govern_carried.carried(repo, onto, picks):
        return {"passthrough": True, "reason": "the rest of the rebase is what saw checked"}, exitcodes.CLEAN
    cannot = "the rest of this rebase could not be checked"
    sides = []
    for pick in picks:
        changed = in_progress.changed_by(Path(repo), pick)
        if changed is None:
            return _rebase_held(repo, cannot, {}, exitcodes.INCOMPLETE, []) if carried_here else _unchecked(repo, cannot)
        sides.append((blob_copies.copy_out_as_written(Path(repo).resolve(), Path(repo), pick, changed,
                                                      "the commits a rebase has left"), changed))
    try:
        payload, code, _already = _scan_arrived(Path(repo), blob_copies.BlobCopies((), ()), (), config, None,
                                                deadline, tuple(sides))
    except (DeadlineReached, ValueError, OSError):
        return _rebase_held(repo, cannot, {}, exitcodes.INCOMPLETE, []) if carried_here else _unchecked(repo, cannot)
    if code == exitcodes.CLEAN and _verdict(payload) in {CLEAN, RESIDUE_VERDICT}:
        return {"passthrough": True, "reason": "the rest of the rebase was checked"}, exitcodes.CLEAN
    if code == exitcodes.INCOMPLETE and not carried_here:
        answer, unchecked_code = _unchecked(repo, cannot)
        return {"scan": payload, **answer}, unchecked_code
    findings = (payload.get("results") or [{}])[0].get("findings") or []
    steps = govern_held.next_steps(_verdict(payload) or "incomplete", findings, [], onto, can_let_in=False)
    return _rebase_held(repo, "the rest of this rebase brings what the check held", payload, code, steps)


def _rebase_held(repo: str, reason: str, payload: dict, code: int, steps: list[str]) -> tuple[dict, int]:
    """Answer a rebase whose rest is held, offering only to leave the folder. Takes the open folder,
    the reason, the scan when there is one, its exit and the steps to show. Returns the answer and
    an exit that is never a success."""
    govern_status.write(repo, "held", reasons=[reason])
    answer: dict = {"reason": reason, "decision": {"choices": [LEAVE_UNCHANGED]},
                    "next_steps": [*steps, "To leave the rebase, run `git rebase --abort`."]}
    if payload:
        answer["scan"] = payload
    return answer, exitcodes.INCOMPLETE if code == exitcodes.CLEAN else code


def _listed(paths: tuple[str, ...]) -> str:
    """Name up to three paths and count the rest. Takes the paths. Returns the words."""
    shown = ", ".join(paths[:3])
    return shown if len(paths) <= 3 else f"{shown} and {len(paths) - 3} more"


def _paths_between(repo: Path, base: str | None, commit: str | None) -> set[bytes] | None:
    """Return every path that differs between two commits, deletions included. Takes the open
    folder and the two commits. Returns the paths, or none when git cannot list them."""
    if not (base and commit):
        return None
    listed = stdout_bytes(repo, ["diff", "--no-renames", "--name-only", "-z", base, commit], context=UNTRUSTED)
    return None if listed is None else {path for path in listed.split(b"\0") if path}


def _refuse_let_in(repo: str, state: dict, accept: str | None, confirm: str | None) -> str:
    """Return why a held update cannot be let in, or an empty string when it can. Takes the open
    folder, the recorded check, the accepted commit and the typed confirmation."""
    if state.get("verdict") not in govern_held.HELD_VERDICTS and not state.get("asks"):
        return "the check did not finish, so there is nothing checked to let in"
    if not accept:
        return "saw held this update; review it, then let it in with --accept and its commit"
    if accept != state.get("commit"):
        return "this is not the update saw checked; check it again"
    if state.get("verdict") == INFECTED and confirm != govern_held.folder_name(repo):
        return "to let in an infected update, type the folder's name with --confirm"
    return ""


def verdict(repo: str, config: str | None = None) -> tuple[dict, int]:
    """Answer whether the open folder's current tree is one saw let in. Takes the open folder and the
    operator config. Returns `(payload, exit)`; `governed` is `let-in` (scanned clean by a hook, or
    applied by govern, clean or residue, with the tree still matching), `not-let-in` (an unknown
    commit, or a working tree changed on top of one saw let in), or `could-not-answer`, and
    `interrupted` names where the folder is when an apply did not finish."""
    body, code = _verdict_of(repo, config)
    matches = interrupted_apply(repo)
    if matches is not None:
        body["interrupted"] = {"matches": matches}
    return body, code


def _verdict_of(repo: str, config: str | None) -> tuple[dict, int]:
    """Answer the verdict question. Takes the open folder and the operator config. Returns what
    `verdict` returns, without the interruption."""
    root = Path(repo)
    head = stdout(root, ["rev-parse", "--verify", "--quiet", "HEAD"], context=UNTRUSTED).strip() or None
    let_in = clean_ledger.let_in_commit(root, config)
    if not head:
        return _governed("could-not-answer", "could-not-answer", "the open folder has no commit yet",
                         head, let_in), exitcodes.INCOMPLETE
    accepted = clean_ledger.accepted_verdict(root, head)
    if accepted:
        return _governed("not-let-in", "let-in-by-you",
                         f"you let this tree in although saw found it {accepted}",
                         head, let_in), exitcodes.FINDINGS
    if not clean_ledger.governed(root, clean_ledger.clean_key(head, config)):
        return _governed("not-let-in", "unknown-commit", "this tree is not one saw let in",
                         head, let_in), exitcodes.FINDINGS
    changed = uncommitted_paths(root)
    if changed is None:
        return _governed("could-not-answer", "could-not-answer", "the working tree could not be read",
                         head, let_in), exitcodes.INCOMPLETE
    if changed:
        return _governed("not-let-in", "tree-changed",
                         "the working tree changed on top of a tree saw let in",
                         head, let_in), exitcodes.FINDINGS
    return _governed("let-in", "let-in", "this tree is one saw let in", head, let_in), exitcodes.CLEAN


def _governed(verdict: str, code: str, sentence: str,
              head: str | None = None, let_in: str | None = None) -> dict:
    body = {"governed": verdict, "code": code, "reason": sentence}

    if head:
        body["head"] = head
    if let_in:
        body["let_in"] = let_in
    return body


def restore(repo: str, config: str | None = None) -> tuple[dict, int]:
    """Put the open folder back on the commit saw let in, keeping uncommitted work. Takes the open
    folder and the operator config. Returns `(payload, exit)`: `{"restored": true, "commit": <id>}`,
    or `{"restored": false, "reason": <sentence>}` with the open folder unchanged. Writes the same
    record as a check: putting back, then applied or finished."""
    let_in = clean_ledger.let_in_commit(Path(repo), config)
    if not let_in:
        reason = "saw has not let a tree into this folder, so there is nothing to put back"
        govern_status.write(repo, "finished", reasons=[reason])
        return {"restored": False, "reason": reason}, exitcodes.INCOMPLETE
    govern_status.write(repo, "checking", step="putting the folder back")
    reason = incoming.restore(Path(repo), let_in)
    if reason:
        govern_status.write(repo, "finished", reasons=[reason])
        return {"restored": False, "reason": reason}, exitcodes.INCOMPLETE
    govern_status.write(repo, "applied", verdict="clean")
    return {"restored": True, "commit": let_in}, exitcodes.CLEAN


def _scan_files(files: Path, paths: tuple[str, ...], policy) -> ScanResult:
    with LocalRepoTarget(str(files), str(files), policy.opts, include_only=paths) as target:
        return scan_target(target, policy.signatures, policy.allowlist)


def _scan_arrived(root: Path, landing: "blob_copies.BlobCopies", paths: tuple[str, ...], config: str | None,
                  base: str | None = None, deadline: float | None = None,
                  versions: tuple = (), folder: "Path | None" = None) -> tuple[dict, int, list[dict]]:
    """Scan the files an update brought, as they will be written, and each other version of files
    it brings, within `deadline` seconds when given. Takes the holding work tree, the copies of what
    lands, the arrived paths, the operator config, the commit saw last let in, the deadline, the
    copies of the other versions as (copies, paths) and the top of the folder whose files are on
    disk now. Returns the scan document, its exit, and the findings the folder already had before
    the update, on disk or in the commit saw let in, which do not count toward the verdict. Raises
    DeadlineReached at the deadline."""
    policy = operator_policy(config)
    sides = [(landing, paths), *versions]
    counted = sum(len(names) for _, names in sides)
    size = sum(pathsafe.regular_size(folder, names) for copied, _ in sides for folder, names in copied.folders)
    already: list = []
    result = None
    with Pace(current(), deadline) as pace:
        pace.plan(str(root), files=counted, size=size, commits=0, workers=1)
        pace.begin(str(root), "files", counted, counted=False)
        try:
            for copied, names in sides:
                found = _scan_copies(copied, policy)
                if found.findings and (base or folder):
                    before = _scan_before(root, base, folder, names, policy)
                    already += govern_held.set_aside_already_there(found, before)
                result = found if result is None else joined(result, found)
        except KeyboardInterrupt:
            if pace.expired:
                raise DeadlineReached from None
            raise
    report = ScanReport(generated_at=now_iso(), results=[result])
    if report.any_infected:
        code = exitcodes.FINDINGS
    elif report.any_error:
        code = exitcodes.INCOMPLETE
    else:
        code = exitcodes.CLEAN
    already_there = []
    for finding in already:
        body = finding.to_dict()
        body["description"] = described(body.get("signature_id", ""), body.get("category", ""),
                                        body.get("description"))
        body["pre_existing"] = True
        if body not in already_there:
            already_there.append(body)
    return _in_plain_words(report.to_payload()), code, already_there


def _scan_before(root: Path, base: str | None, folder: "Path | None", names: tuple[str, ...], policy) -> ScanResult:
    """Scan the files an update changes in the form the folder had them before it: on disk now, and
    in the commit saw last let in. Takes the holding work tree, that commit, the folder's top, the
    paths and the operator's policy. Returns one result."""
    befores = []
    if folder is not None:
        befores.append(blob_copies.copy_out_files(folder, names, "the files an update changes, as they are on disk"))
    if base:
        befores.append(blob_copies.copy_out(Path(root), base, names, "the files an update changed, as saw let them in"))
    result = _scan_copies(befores[0], policy)
    for copies in befores[1:]:
        result = joined(result, _scan_copies(copies, policy))
    return result


def _scan_copies(copies: "blob_copies.BlobCopies", policy) -> ScanResult:
    """Scan each folder of copied files and join the results. Takes the copies and the operator's
    policy. Returns one result, errored when a file could not be copied."""
    result = None
    for folder, names in copies.folders:
        found = _scan_files(folder, names, policy)
        result = found if result is None else joined(result, found)
    if result is None:
        result = _scan_files(scratch.new_dir("the files an update brought in"), (), policy)
    if copies.not_copied:
        result.keep_first_error(unreadable(copies.not_copied))
    return result


def _verdict(payload: dict) -> str:
    results = payload.get("results") or []
    if results and isinstance(results[0], dict) and isinstance(results[0].get("verdict"), str):
        return results[0]["verdict"]
    return ""


def _applied(done: bool, sentence: str, outcome: str) -> tuple[dict, int]:
    body: dict = {"applied": done, "outcome": outcome}
    if sentence:
        body["reason"] = sentence
    return body, exitcodes.CLEAN if done else exitcodes.INCOMPLETE


def _write_state(into: Path, arrived: "incoming.Arrived", releasable: bool,
                 clean_mark: str | None = None, applied_mark: str | None = None,
                 verdict: str | None = None, written: dict | None = None, asks: bool = False) -> str:
    """Record a checked update for `apply`. Takes the holding directory, what arrived, whether it
    may be brought in, the clean and applied marks, the verdict, the sha256 each written file must
    hold and whether it asks first. Returns the id of the recorded state."""
    state_id = secrets.token_hex(16)
    body = {"schema": SCHEMA, "state_id": state_id, "releasable": releasable, "root": str(arrived.root),
            "paths": list(arrived.paths), "mode": arrived.mode, "commit": arrived.commit,
            "base": arrived.base, "head": arrived.head, "refs": [list(i) for i in arrived.refs],
            "stopped": arrived.stopped.record() if arrived.stopped else None,
            "finished": arrived.finished, "left_out": arrived.left_out,
            "clean_mark": clean_mark, "applied_mark": applied_mark, "verdict": verdict,
            "written": written or {}, "asks": asks}
    path = Path(into) / _STATE
    temporary = Path(into) / holding_directory.STATE_BEING_WRITTEN
    temporary.write_text(json.dumps(body), encoding="utf-8")
    temporary.replace(path)
    return state_id


def _read_state(into: Path) -> dict | None:
    try:
        loaded = json.loads((Path(into) / _STATE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None
