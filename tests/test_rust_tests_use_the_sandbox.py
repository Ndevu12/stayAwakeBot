"""Every rebuild test runs in a sandbox: a Rust test that touches files, the environment or programs
builds its world inside `Isolated`, and a rebuild Python test starts programs only with the suite's
own environment."""
import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOUCHES_THE_SYSTEM = re.compile(r"\bfs::|std::fs|File::(?:open|create)|create_dir|Command::new|env::var|current_dir")
LEAVES_THE_SANDBOX = re.compile(r"temp_dir\(|set_var\(|remove_var\(|set_current_dir\(|\"/tmp|home_dir\(")
TEST_START = re.compile(r"(?m)^#\[test\]\s*\n(?:#\[[^\n]*\]\s*\n)*\s*(?:pub\s+)?fn\s+(\w+)")
DEFINITION = re.compile(r"(?m)^(?:pub(?:\([^)]*\))?\s+)?(?:struct|fn|impl)\s+(\w+)")
STARTS_A_PROGRAM = {"run", "Popen", "check_output", "check_call", "call"}


def rust_test_files() -> list[Path]:
    """List the Rust test files. Returns their paths."""
    return sorted((REPO_ROOT / "crates").glob("*/tests/**/*.rs"))


def sandboxed_names(text: str) -> set[str]:
    """Name what a test file defines that builds a sandbox. Takes the file's text. Returns `Isolated`
    and every struct, function or impl whose definition makes one, followed through each other."""
    pieces = [(match[1], text[match.start():following.start() if following else len(text)])
              for match, following in zip(DEFINITION.finditer(text), [*list(DEFINITION.finditer(text))[1:], None])]
    names = {"Isolated"}
    while True:
        more = {name for name, body in pieces if name not in names and any(re.search(rf"\b{known}\b", body)
                                                                                for known in names)}
        if not more:
            return names
        names |= more


def tests_outside_the_sandbox(text: str) -> list[str]:
    """Name the tests that touch files, the environment or programs without a sandbox. Takes a test
    file's text. Returns the test names."""
    names = sandboxed_names(text)
    starts = list(TEST_START.finditer(text))
    outside = []
    for test, following in zip(starts, [*starts[1:], None]):
        body = text[test.end():following.start() if following else len(text)]
        if TOUCHES_THE_SYSTEM.search(body) and not any(re.search(rf"\b{name}\b", body) for name in names):
            outside.append(test[1])
    return outside


def environment_kept(node: ast.expr, assigned: dict[str, list[ast.expr]]) -> bool:
    """Tell whether an environment given to a program keeps the suite's own. Takes the expression and
    the module's assignments by name. Returns the answer."""
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if isinstance(node, ast.Name) and node.id in assigned:
        return all(environment_kept(value, assigned) for value in assigned[node.id])
    return "os.environ" in ast.unparse(node)


def programs_started_outside_the_suite(source: str) -> list[int]:
    """Find where a Python test starts a program with an environment not built from its own. Takes the
    module's source. Returns the line numbers."""
    tree = ast.parse(source)
    assigned: dict[str, list[ast.expr]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in STARTS_A_PROGRAM:
            for keyword in node.keywords:
                if keyword.arg == "env" and not environment_kept(keyword.value, assigned):
                    lines.append(node.lineno)
    return lines


class RebuildTestsRunInTheSandbox(unittest.TestCase):

    def test_every_rust_test_that_touches_the_system_builds_a_sandbox(self):
        outside = [f"{path.relative_to(REPO_ROOT)}::{name}" for path in rust_test_files()
                   for name in tests_outside_the_sandbox(path.read_text(encoding="utf-8"))]
        self.assertEqual(outside, [])

    def test_no_rust_test_reaches_past_its_sandbox(self):
        reaching = [f"{path.relative_to(REPO_ROOT)}: {found}" for path in rust_test_files()
                    for found in LEAVES_THE_SANDBOX.findall(path.read_text(encoding="utf-8"))]
        self.assertEqual(reaching, [])

    def test_rebuild_python_tests_start_programs_in_the_suite_environment(self):
        modules = [*REPO_ROOT.glob("tests/test_rust_*.py"), *REPO_ROOT.glob("tests/parity/*.py"),
                   REPO_ROOT / "tests" / "support" / "rust_probe.py"]
        outside = [f"{path.relative_to(REPO_ROOT)}:{line}" for path in sorted(modules)
                   for line in programs_started_outside_the_suite(path.read_text(encoding="utf-8"))]
        self.assertEqual(outside, [])

    def test_the_checks_tell_a_sandboxed_test_from_one_that_is_not(self):
        fixture = "struct Fixture { isolated: Isolated }\nimpl Fixture { fn new() -> Fixture { Isolated::new(\"x\") } }\n"
        inside = fixture + "#[test]\nfn reads() {\n    let f = Fixture::new();\n    fs::write(f.root(), \"\");\n}\n"
        outside = "#[test]\nfn writes() {\n    fs::write(\"x\", \"\");\n}\n#[test]\nfn pure() {\n    assert!(true);\n}\n"
        self.assertEqual(tests_outside_the_sandbox(inside), [])
        self.assertEqual(tests_outside_the_sandbox(outside), ["writes"])
        self.assertEqual(LEAVES_THE_SANDBOX.findall("let t = std::env::temp_dir();"), ["temp_dir("])
        started = ("import os, subprocess\nkept = {**os.environ, 'A': '1'}\nsubprocess.run(['x'], env=kept)\n"
                   "subprocess.run(['x'], env={'PATH': '/bin'})\nsubprocess.run(['x'])\n")
        self.assertEqual(programs_started_outside_the_suite(started), [4])


if __name__ == "__main__":
    unittest.main()
