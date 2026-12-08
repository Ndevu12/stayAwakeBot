"""The Rust saw reads a command line exactly as main's saw does."""
import argparse
import contextlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from stayawake.cli import dispatch

REPO_ROOT = Path(__file__).resolve().parents[1]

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
]


def passes_on_an_unknown_joined_flag() -> bool:
    parser = argparse.ArgumentParser(exit_on_error=False)
    parser.add_argument("-r", action="store_true")
    try:
        return parser.parse_known_args(["-rz"])[1] == ["-z"]
    except (argparse.ArgumentError, SystemExit):
        return False


if not passes_on_an_unknown_joined_flag():
    COMMAND_LINES.remove(["scan", "-rz"])


def as_json(value):
    return str(value) if isinstance(value, float) and not math.isfinite(value) else value


def without_choice_quotes(outcome: dict) -> dict:
    if "invalid choice" not in outcome.get("message", ""):
        return outcome
    head, _, choices = outcome["message"].partition("(choose from ")
    return {**outcome, "message": head + "(choose from " + re.sub(r"'([^']*)'", r"\1", choices)}


def main_reads(argv: list[str]) -> dict:
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = dispatch._parsed(dispatch.build_parser(), list(argv))
    except SystemExit as stopped:
        if stopped.code == 0:
            return {"outcome": "version" if out.getvalue().startswith("saw (") else "help"}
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
        differing = [(argv, ours, main_reads(argv)) for argv, ours in zip(COMMAND_LINES, rust)
                     if without_choice_quotes(ours) != without_choice_quotes(main_reads(argv))]
        self.assertEqual(differing, [], f"{len(differing)} of {len(COMMAND_LINES)} command lines differ from main")


if __name__ == "__main__":
    unittest.main()
