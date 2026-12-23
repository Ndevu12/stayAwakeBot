"""Main's `saw govern classify` answer as main's own git stand-in decides the command, with the
subcommands and words the Rust build alone reads as bringing no files: a git command saw is asked
about is answered as main's prepare answers it before any replay."""
import contextlib
import os
from pathlib import Path
from unittest import mock

from stayawake.bots.security import govern as core, govern_command
from stayawake.lib.git import folder_guard, runs_directly, typed_command

MAINS_CLASSIFY = core.classify


MAINS_TABLES = runs_directly.tables
ONLY_THE_RUST_BUILD = "subcommands_only_the_rust_build_reads_as_bringing_no_files"
WORDS = "subcommand_words_that_bring_no_files"


def words_that_bring_nothing() -> dict[str, tuple[str, ...]]:
    """Return the words the Rust build reads as bringing no files, by subcommand, an empty word for
    the subcommand alone."""
    by_subcommand: dict[str, tuple[str, ...]] = {}
    for entry in MAINS_TABLES()[WORDS]:
        sub, _, word = entry.partition(" ")
        by_subcommand[sub] = by_subcommand.get(sub, ()) + (word,)
    return by_subcommand


@contextlib.contextmanager
def the_rust_builds_tables():
    """Within the block, main reads the subcommands and words the Rust build alone reads as bringing
    no files as its own."""
    tables = dict(MAINS_TABLES())
    tables["subcommands_that_bring_no_files"] += tables[ONLY_THE_RUST_BUILD]
    with mock.patch.object(runs_directly, "tables", lambda: tables), \
            mock.patch.object(govern_command, "_BRINGS_NOTHING_BY_WORD", words_that_bring_nothing()):
        yield


def classified(repo: str, tool: str, args: list[str], environ: dict | None = None) -> tuple[dict, int]:
    """Return main's classify answer and exit with the Rust build's tables, prepare's answer before
    a replay in place of what main's classify says of a git command saw is asked about."""
    with the_rust_builds_tables():
        return _classified(repo, tool, args, environ)


def _classified(repo: str, tool: str, args: list[str], environ: dict | None) -> tuple[dict, int]:
    """Return main's classify answer and exit, prepare's answer before a replay in place of what it
    says of a git command saw is asked about."""
    body, code = MAINS_CLASSIFY(repo, tool, args, environ)
    if tool != "git" or not body["readable"] or not body["checked"] or "reason" in body:
        return body, code
    environ = dict(os.environ) if environ is None else environ
    decided = runs_directly.decide(tool, list(args), Path(repo), environ)
    read = typed_command.read(list(args), environ)
    if isinstance(read, str):
        body["reason"] = read
        return body, code
    before = govern_command.before_replay(_acted_on(repo, args), read, decided == runs_directly.CHECKED_FOR_WHAT_IT_NAMES)
    if before is None or before.kind == govern_command.CONTINUES_A_REBASE:
        return body, code
    if before.kind != govern_command.PASSTHROUGH:
        body["reason"] = before.reason
        return body, code
    body["brings_files"] = False
    overrides = folder_guard.guard(repo, list(args), environ)
    if overrides.refusal:
        body["reason"] = overrides.refusal
    else:
        body["checked"] = False
        body["run_with"] = overrides.run_with()
    return body, code


def _acted_on(repo: str, args: list[str]) -> Path:
    """Return the folder a git command line acts on: the folder it runs in, joined with each `-C` path."""
    target = Path(repo)
    for path in runs_directly._read_line(list(args)).folders:
        if path:
            target = target / path
    return target
