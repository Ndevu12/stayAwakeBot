"""The Rust saw reads a command line exactly as main's saw does, for every command main has."""
import argparse
import contextlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from stayawake.cli import dispatch
from stayawake.utils import env
from tests.support import command_tree

REPO_ROOT = Path(__file__).resolve().parents[1]
HELP_COLUMNS = 100
HELP_LAYOUT_IS_COMPARED = sys.version_info >= (3, 13)

COMMAND_LINES = [
    ["scan"], ["s"], ["sc", "a", "b"], ["scan", "a", "-j", "2", "b"], ["scan", "-j3"], ["scan", "-j", "auto"],
    ["scan", "-j", "AUTO"], ["scan", "-j", " 3 "], ["scan", "-j", "0"], ["scan", "-j", "x"], ["scan", "-j"],
    ["scan", "-j", "-1"], ["scan", "--jobs=4"], ["scan", "--jo", "4"], ["scan", "--no"], ["scan", "--no-s"],
    ["scan", "--no-a"], ["scan", "--deadline", "5"], ["scan", "--deadline", "0"], ["scan", "--deadline", "abc"],
    ["scan", "--deadline", "1e2"], ["scan", "--deadline", "inf"], ["scan", "--json", "--progress", "jsonl"],
    ["scan", "--progress", "x"], ["scan", "--progress=jsonl"], ["scan", "-rx"], ["scan", "-rz"],
    ["scan", "-xr", "--deep"], ["scan", "-p", "a", "-p", "b", "c"], ["scan", "-pa"], ["scan", "-p=a"],
    ["scan", "--path=a=b"], ["scan", "--user", "u", "--org", "o", "--org", "p"], ["scan", "--json=1"],
    ["scan", "--foo"], ["scan", "--foo", "bar"], ["scan", "--", "-x", "--json"], ["scan", "-"], ["scan", "-h"],
    ["scan", "a", "--help"], ["--version"], ["scan", "--version"], ["scan", "--stream"],
    ["scan", "--no-stream", "--stream"], ["scan", "-c", "cfg.yml", "-d", "out", "--sarif", "f.sarif"],
    ["scan", "-d"], ["scan", "--reports", "x"], ["scan", "a b"], ["scan", "-a b"], ["scan", "-1"], ["scan", "-1.5"],
    ["scan", "--alert", "--pager", "--history", "--require-db", "--no-advisories"], ["scan", "-r", "--remote"],
    ["scan", "-x", "a", "--", "b"], ["scan", "--config"], ["scan", "--config", "--json"], ["-h"], [],
    ["scan", "--progress", "x\u00a0y"], ["scan", "--progress", "it's"], ["scan", "-j", "\u200b"],
    ["scan", "-j", "\x7f\U000e0001"], ["scan", "--deadline", "\u2028"],
    ["scan", "-j", "10000000000000000000000"], ["scan", "-j", "\u0663"], ["scan", "-j", "1_0"], ["scan", "-j", "\x1c4"],
    ["scan", "-j", "\u20034\u2003"], ["scan", "-j", "-0"], ["scan", "--deadline", "1_5"], ["scan", "--deadline", "\u0665"],
    ["scan", "--deadline", "nan"], ["scan", "--deadline", "\x1c5"], ["db", "status", "--max-age-days", "99999999999999999999"],
    ["db", "status", "--max-age-days", "\u0661\u0662"], ["db", "status", "--max-age-days", " -3 "],
    ["db", "status", "--max-age-days", "\x1c3"],
]


def passes_on_an_unknown_joined_flag() -> bool:
    parser = argparse.ArgumentParser(exit_on_error=False)
    parser.add_argument("-r", action="store_true")
    try:
        return parser.parse_known_args(["-rz"])[1] == ["-z"]
    except (argparse.ArgumentError, SystemExit):
        return False


def drops_a_marker_before_a_subcommand() -> bool:
    parser = argparse.ArgumentParser(exit_on_error=False)
    parser.add_subparsers(dest="command").add_parser("x")
    try:
        return parser.parse_args(["--", "x"]).command == "x"
    except (argparse.ArgumentError, SystemExit):
        return False


def leaves_the_rest_of_a_line_optional() -> bool:
    parser = argparse.ArgumentParser(exit_on_error=False)
    parser.add_argument("event")
    parser.add_argument("rest", nargs=argparse.REMAINDER)
    try:
        parser.parse_args([])
    except argparse.ArgumentError as refused:
        return "rest" not in str(refused)
    except SystemExit:
        return False
    return False


COMMAND_LINES += [line for line in command_tree.command_lines() if line not in COMMAND_LINES]

if not passes_on_an_unknown_joined_flag():
    COMMAND_LINES.remove(["scan", "-rz"])
if not drops_a_marker_before_a_subcommand():
    COMMAND_LINES = [line for line in COMMAND_LINES if line[-2:] != ["--", "nope"]]
REST_OF_LINE_NAMES = set() if leaves_the_rest_of_a_line_optional() else command_tree.rest_of_line_names()


def as_json(value):
    if isinstance(value, int) and not isinstance(value, bool) and not -2 ** 63 <= value < 2 ** 63:
        return str(value)
    return str(value) if isinstance(value, float) and not math.isfinite(value) else value


def comparable(outcome: dict) -> dict:
    if outcome["outcome"] == "help" and not HELP_LAYOUT_IS_COMPARED:
        return {"outcome": "help"}
    head, found, names = outcome.get("message", "").partition("the following arguments are required: ")
    if found and REST_OF_LINE_NAMES:
        kept = [name for name in names.split(", ") if name not in REST_OF_LINE_NAMES]
        return {**outcome, "message": head + found + ", ".join(kept)}
    if "invalid choice" not in outcome.get("message", ""):
        return outcome
    head, _, choices = outcome["message"].partition("(choose from ")
    return {**outcome, "message": head + "(choose from " + re.sub(r"'([^']*)'", r"\1", choices)}


def main_reads(argv: list[str]) -> dict:
    out, err = io.StringIO(), io.StringIO()
    columns = {**os.environ, "COLUMNS": str(HELP_COLUMNS), "NO_COLOR": "1", "PYTHON_COLORS": "0"}
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), env.running_in(columns):
            args = dispatch._parsed(dispatch.build_parser(), list(argv))
    except SystemExit as stopped:
        if stopped.code == 0:
            if out.getvalue().startswith("saw ("):
                return {"outcome": "version"}
            return {"outcome": "help", "help": out.getvalue()}
        prog, _, message = err.getvalue().strip().splitlines()[-1].partition(": error: ")
        return {"outcome": "error", "prog": prog, "message": message}
    return {"outcome": "run", "values": {name: as_json(value) for name, value in vars(args).items() if name != "func"}}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class CommandLinesAreReadAsMainReadsThem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-cli", "--example", "arguments_probe"], cwd=REPO_ROOT,
                       check=True)
        cls.tool = REPO_ROOT / "target" / "debug" / "examples" / "arguments_probe"

    def test_every_command_line_is_read_as_main_reads_it(self):
        lines = "".join(json.dumps(argv) + "\n" for argv in COMMAND_LINES)
        done = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True)
        rust = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual(len(rust), len(COMMAND_LINES))
        differing = []
        for argv, ours in zip(COMMAND_LINES, rust):
            theirs = main_reads(argv)
            if comparable(ours) != comparable(theirs):
                differing.append((argv, ours, theirs))
        self.assertEqual(differing, [], f"{len(differing)} of {len(COMMAND_LINES)} command lines differ from main")


if __name__ == "__main__":
    unittest.main()
