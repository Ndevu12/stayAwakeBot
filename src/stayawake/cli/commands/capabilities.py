#!/usr/bin/env python3
"""`saw capabilities` — what this saw supports, for a program that runs it."""
from __future__ import annotations

import argparse
import json
import sys

from stayawake.bots.mcp import launch
from stayawake.cli._meta import __version__
from stayawake.cli.argtypes import no_stream_requested
from stayawake.cli.helptext import add_command
from stayawake.utils import exitcodes
from stayawake.utils.host import saw_runs_here
from stayawake.utils.json_documents import (FIX_ASK_SCHEMA_VERSION,
                                            SCHEMA_VERSION_OF_EACH_DOCUMENT, command_of, versioned)
from stayawake.utils.streaming import say


def register(sub) -> None:
    p = add_command(
        sub, "capabilities",
        help="what this saw supports, for tools that run it",
        description=(
            "Print this saw's version, the schema version of each JSON document it prints, and "
            "the features it has. A program that runs saw reads this instead of comparing "
            "version numbers. Offline and read-only."),
        examples=[
            ("saw capabilities --json", "for a program to read"),
            ("saw capabilities", "the same, for a person"),
        ])
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=lambda a: run(a, sub.choices))


def _names_json(text: str) -> bool:
    """Say whether `text` names JSON output. A progress choice of `jsonl` does not."""
    return "json" in text.replace("jsonl", "")


def asks_for_json(parser: argparse.ArgumentParser) -> bool:
    """Say whether `parser` can ask for JSON output. Takes a command's parser. Returns whether one
    of its options names JSON, by its flag, its destination or one of its choices."""
    return any(_names_json(action.dest or "")
               or any(_names_json(option) for option in action.option_strings)
               or any(_names_json(str(choice)) for choice in (action.choices or ())
                      if not isinstance(action, argparse._SubParsersAction))
               for action in parser._actions)


def _takes_progress(parser: argparse.ArgumentParser) -> bool:
    """Say whether `parser` takes `--progress`. Returns the answer."""
    return any("--progress" in action.option_strings for action in parser._actions)


def offers_stream(commands: dict[str, argparse.ArgumentParser]) -> bool:
    """Say whether a command shows live progress when its output is not a terminal. Takes the
    top-level commands by name. Returns whether one of them takes `--stream`."""
    return any("--stream" in action.option_strings
               for parser in commands.values() for action in parser._actions)


def offers_ask(commands: dict[str, argparse.ArgumentParser]) -> bool:
    """Say whether `saw fix` lets a program answer its questions. Takes the top-level commands by
    name. Returns whether `fix` takes `--ask`."""
    parser = commands.get("fix")
    return parser is not None and any("--ask" in action.option_strings for action in parser._actions)


def offers_progress(commands: dict[str, argparse.ArgumentParser]) -> bool:
    """Say whether scan, audit or fix write progress events. Takes the top-level commands by name.
    Returns whether one of them takes `--progress`."""
    return any(_takes_progress(parser) for name in ("scan", "audit", "fix")
               if (parser := commands.get(name)) is not None)


def _takes(parser: argparse.ArgumentParser, flag: str) -> bool:
    """Return whether `parser` accepts `flag`."""
    return any(flag in action.option_strings for action in parser._actions)


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    """The subcommands `parser` offers, by name. Returns an empty mapping when it has none."""
    return next((action.choices for action in parser._actions
                 if isinstance(action, argparse._SubParsersAction)), {})


def govern_features(commands: dict[str, argparse.ArgumentParser]) -> list[str]:
    """Features a program asks about by name for `govern`'s subcommands. Takes the top-level
    commands. Returns `govern.progress.jsonl` when `prepare` or `apply` writes progress events,
    `govern.decision`, `govern.conflicts`, `govern.status.held_details` and `govern.questions` when
    `prepare` exists, `govern.apply.outcome`, `govern.lock` and `govern.apply.expect` for `apply`,
    `govern.classify`, `govern.classify.run_with` and `govern.classify.serve` for `classify`, and
    `govern.verdict`, `govern.restore` and `govern.trust` when those subcommands exist."""
    subs = _subcommands(commands["govern"]) if "govern" in commands else {}
    feats: list[str] = []
    if any(_takes_progress(subs[name]) for name in ("prepare", "apply") if name in subs):
        feats.append("govern.progress.jsonl")
    if "prepare" in subs:
        feats.append("govern.decision")
        feats.append("govern.held.decision")
        feats.append("govern.passthrough")
        feats.append("govern.conflicts")
        feats.append("govern.status.held_details")
        feats.append("govern.questions")
    if "prepare" in subs and _takes(subs["prepare"], "--deadline"):
        feats.append("govern.deadline")
    if "apply" in subs:
        feats.append("govern.apply.outcome")
        feats.append("govern.lock")
    if "apply" in subs and _takes(subs["apply"], "--expect"):
        feats.append("govern.apply.expect")
    feats += [f"govern.{name}" for name in ("classify", "verdict", "restore", "trust") if name in subs]
    if "classify" in subs:
        feats.insert(feats.index("govern.classify") + 1, "govern.classify.run_with")
    if "classify" in subs and _takes(subs["classify"], "--serve"):
        feats.insert(feats.index("govern.classify.run_with") + 1, "govern.classify.serve")
    return feats


def prints_json(commands: dict[str, argparse.ArgumentParser], document: str) -> bool:
    """Say whether the command that prints `document` accepts JSON output.

    Takes the top-level commands by name. Returns False when the command does not exist."""
    parser = None
    for word in command_of(document):
        parser = commands.get(word)
        if parser is None:
            return False
        commands = _subcommands(parser)
    return parser is not None and asks_for_json(parser)


def capabilities(commands: dict[str, argparse.ArgumentParser]) -> dict:
    """Describe what this saw supports. Takes the top-level commands by name. Returns the version,
    each JSON document's schema version, the features, the platform and where saw's git stand-in
    is installed."""
    documents = {document: version for document, version in SCHEMA_VERSION_OF_EACH_DOCUMENT.items()
                 if prints_json(commands, document)}
    features = [".".join(command_of(document)) + ".json" for document in documents]
    if offers_progress(commands):
        features.append("progress.jsonl")
    if offers_ask(commands):
        documents["fix-ask"] = FIX_ASK_SCHEMA_VERSION
        features.append("fix.ask.json")
    if offers_stream(commands):
        features.append("stream")
    if "scan" in commands and _takes_progress(commands["scan"]):
        features.append("scan.plan")
    if "scan" in commands and _takes(commands["scan"], "--deadline"):
        features.append("scan.deadline")
    if "scan" in commands and _takes(commands["scan"], "--base"):
        features.append("scan.base")
    features.extend(govern_features(commands))
    features.extend(name for name in ("serve", "mcp") if name in commands)
    return versioned("capabilities", {
        "version": __version__,
        "schema_versions": documents,
        "features": features,
        "platform": {"os": sys.platform, "supported": saw_runs_here()},
        "programs": {"git_standin": launch.standin_binary()},
    })


def run(a: argparse.Namespace, commands: dict[str, argparse.ArgumentParser]) -> int:
    held = capabilities(commands)
    if a.json:
        print(json.dumps(held, indent=2))
        return exitcodes.CLEAN
    lines = [f"saw {held['version']} on {held['platform']['os']}"
             + ("" if held["platform"]["supported"] else " (not supported)"),
             "JSON documents and their schema versions:"]
    lines += [f"  {document:<14}{version}" for document, version in held["schema_versions"].items()]
    lines.append("Features: " + ", ".join(held["features"]))
    lines.append("Git stand-in: " + (held["programs"]["git_standin"] or "not installed"))
    say("\n".join(lines), no_stream=no_stream_requested(a))
    return exitcodes.CLEAN
