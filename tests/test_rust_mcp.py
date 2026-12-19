"""The Rust `saw mcp` answers an editor's agent exactly as main's does: the same reply to every line,
in the same order, for the greeting, the tool list, each tool on a clean and an infected folder, a
repeated question, bad requests and unknown tools. Each side runs in a home of its own."""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from tests.support import isolation, samples
from tests.support.rust_probe import REPO_ROOT, TARGET_DIR, built_program

_SESSION = REPO_ROOT / "src" / "stayawake" / "bots" / "mcp" / "session"
_RECORDED = _SESSION / "tests" / "recorded_replies.txt"
_MAINS_TARGET = TARGET_DIR / "main-mcp-session"
_RELEASE = re.compile(r'"text":"saw [^"]*"')
_GENERATED_AT = re.compile(r'\\"generated_at\\":\\"[^"\\]*\\"')
_PROCESS_COUNTS = re.compile(r"\d+ of \d+ running processes")


def _mains_session() -> Path:
    """Build the program main's `saw mcp` starts, in a target folder of its own."""
    subprocess.run(["cargo", "build", "-q", "--manifest-path", str(_SESSION / "Cargo.toml"), "--bin", "saw-mcp"],
                   cwd=REPO_ROOT, env={**os.environ, "CARGO_TARGET_DIR": str(_MAINS_TARGET)}, check=True)
    return _MAINS_TARGET / "debug" / "saw-mcp"


def _recorded_requests() -> list[str]:
    """Read the recorded requests whose replies do not come from a scan, an audit or an update."""
    lines = _RECORDED.read_text(encoding="utf-8").splitlines()
    kept = []
    for index, line in enumerate(lines):
        if not line.startswith("> "):
            continue
        reply = lines[index + 1] if index + 1 < len(lines) and lines[index + 1].startswith("< ") else ""
        if "9.9.9" not in reply:
            kept.append(line[2:])
    return kept


def _call(number: int, tool: str, arguments: dict) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": 1000 + number, "method": "tools/call",
                       "params": {"name": tool, "arguments": arguments}})


def _tool_calls(home: Path) -> list[str]:
    """Write the folders each tool is asked about into a home, and the calls that ask."""
    clean = home / "clean"
    clean.mkdir()
    (clean / "index.js").write_text("console.log('hello');\n", encoding="utf-8")
    infected = samples.write_infected_project(home / "infected")
    first_infected_file = sorted(path for path in infected.rglob("*") if path.is_file())[0]
    calls = [
        ("saw_scan_folder", {"path": str(clean)}),
        ("saw_scan_folder", {"path": str(clean)}),
        ("saw_scan_folder", {"path": str(infected)}),
        ("saw_scan_files", {"paths": [str(clean / "index.js"), str(first_infected_file)]}),
        ("saw_scan_files", {"paths": [str(clean / "index.js")]}),
        ("saw_verdict", {"path": str(infected)}),
        ("saw_verdict", {"path": str(home / "missing")}),
        ("saw_audit_summary", {}),
        ("saw_audit_summary", {"again": True}),
        ("saw_audit_summary", {}),
        ("saw_govern_update", {"repo": str(home / "missing"), "tool": "git", "args": ["pull"]}),
        ("saw_govern_update", {"repo": str(clean), "tool": "gh", "args": ["pr", "checkout", "1"]}),
        ("saw_govern_update", {"repo": str(clean), "tool": "svn", "args": []}),
        ("no_such_tool", {"path": str(clean)}),
    ]
    return [_call(number, tool, arguments) for number, (tool, arguments) in enumerate(calls)]


def _replies(command: list[str], home: Path, lines: list[str], extra: dict) -> tuple[list[str], int]:
    """Send every line to a running `saw mcp` in a home, close its input, and read its replies."""
    environment = {**os.environ, **isolation.environment_for(home), **extra}
    done = subprocess.run(command, cwd=home, env=environment, input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True, timeout=900, check=False)
    return done.stdout.splitlines(), done.returncode


def _normalised(reply: str, home: Path) -> str:
    """Name the home, the release and the moment a scan was written the same on both sides."""
    reply = reply.replace(str(home), "<HOME>")
    reply = _RELEASE.sub('"text":"saw <RELEASE>"', reply)
    reply = _GENERATED_AT.sub(r'\\"generated_at\\":\\"<WHEN>\\"', reply)
    return _PROCESS_COUNTS.sub("<N> of <N> running processes", reply)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class McpAnswersAsMainDoes(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.rust_saw = built_program("saw-cli", "saw")
        cls.mains_session = _mains_session()

    def setUp(self):
        self.homes = {side: isolation.new_home() for side in ("main", "rust")}
        for home in self.homes.values():
            self.addCleanup(shutil.rmtree, home, True)

    def _mains(self, lines_for) -> tuple[list[str], int]:
        home = self.homes["main"]
        extra = {"PYTHONPATH": str(REPO_ROOT / "src"), "SAW_MCP_BIN": str(self.mains_session)}
        return _replies([sys.executable, "-m", "stayawake", "mcp"], home, lines_for(home), extra)

    def _rusts(self, lines_for) -> tuple[list[str], int]:
        home = self.homes["rust"]
        saw = home / ".saw-bin" / "saw"
        saw.parent.mkdir()
        saw.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m stayawake "$@"\n', encoding="utf-8")
        saw.chmod(0o755)
        extra = {"PYTHONPATH": str(REPO_ROOT / "src"), "SAW_BIN": str(saw)}
        return _replies([str(self.rust_saw), "mcp"], home, lines_for(home), extra)

    def _same_replies(self, lines_for) -> list[str]:
        """Require each line's reply to match main's, once both homes are named alike."""
        main, main_exit = self._mains(lines_for)
        rust, rust_exit = self._rusts(lines_for)
        self.assertTrue(main, "main's saw mcp gave no reply: its session program did not run")
        main = [_normalised(reply, self.homes["main"]) for reply in main]
        rust = [_normalised(reply, self.homes["rust"]) for reply in rust]
        self.assertEqual(len(main), len(rust))
        for index, (mains, rusts) in enumerate(zip(main, rust)):
            self.assertEqual(mains, rusts, f"reply {index}")
        self.assertEqual(main_exit, rust_exit)
        return main

    def test_each_recorded_request_is_answered_as_main_answers_it(self):
        replies = self._same_replies(lambda home: _recorded_requests())
        self.assertTrue(any('"protocolVersion":"2025-06-18"' in reply for reply in replies))
        self.assertTrue(any('"name":"saw_scan_folder"' in reply for reply in replies))

    def test_each_tool_is_answered_as_main_answers_it(self):
        replies = self._same_replies(_tool_calls)
        texts = [[part["text"] for part in json.loads(reply)["result"]["content"]] if "result" in reply else None
                 for reply in replies]
        self.assertEqual(texts[0][0], "clean")
        self.assertEqual(texts[2][0], "infected")
        self.assertEqual(texts[6], ["not verified", "saw <RELEASE>"])
        self.assertIsNone(texts[-1])

    def test_a_folder_that_has_not_changed_keeps_its_answer(self):
        def asked_twice(home):
            return _tool_calls(home)[:2]
        for side, answers in (("main", self._mains), ("rust", self._rusts)):
            first, second = answers(asked_twice)[0]
            self.assertEqual(json.loads(first)["result"]["content"], json.loads(second)["result"]["content"], side)


if __name__ == "__main__":
    unittest.main()
