"""Each confined capability of the Rust workspace is used only in its home."""

import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

CAPABILITY_USES = {
    "external_programs": re.compile(
        r"\bstd\s*::\s*process\b|\bprocess\s*::|\buse\s+(?:::)?std\s*::\s*\{[^;]*\bprocess\b"
        r"|\bCommand\s*::\s*new\b|\bposix_spawn|\bfork\s*\(|\bvfork\s*\("
        r"|\bexec(?:v|vp|ve|vpe|l|lp|le)\s*\(|\bCreateProcess|\bShellExecute|\bWinExec\b|\bsystem\s*\("),
    "git_commands": re.compile(
        r"\bContext\s*::\s*(?:Untrusted|SawOwned|OperatorPush|OperatorConfig)\b"
        r"|\bsaw_git\s*::(?:\s*\w+\s*::)*\s*(?:\{[^;]*?)?\b(?:Request|prepare|Context)\b"
        r"|\buse\s+(?:::)?saw_git\s+as\b|\bsaw_git\s*::\s*\{[^;]*?\bself\s+as\b|\bsaw_git\s*::(?:\s*\w+\s*::)*\s*\*"),
    "program_runs": re.compile(
        r"\bprograms\s*::\s*(?:\{[^;]*?)?\b(?:run|run_on_terminal|SystemRunner|Invocation)\b"
        r"|\bstreaming\s*::\s*(?:\{[^;]*?)?\bstart\b|\brun_on_terminal\b|\bSystemRunner\b"
        r"|\b(?:programs|streaming)\s+as\b|\b(?:programs|streaming)\s*::\s*\{[^;]*?\bself\s+as\b"),
    "network": re.compile(
        r"\bstd\s*::\s*net\b|\bnet\s*::|\buse\s+(?:::)?std\s*::\s*\{[^;]*\bnet\b"
        r"|\bTcpStream\b|\bTcpListener\b|\bUdpSocket\b|\bsocket\s*\("),
    "regex": re.compile(r"\bregex\s*::|\bRegex(?:Builder|Set|SetBuilder)?\s*::\s*new\b"),
    "signature_loading": re.compile(r"(?<!fn )\b(?:load_signatures|signatures_from_text|signature_file_bytes|signatures_from_file_bytes)\s*\("),
}
_LINE_COMMENT = re.compile(r"//[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def _homes(root: Path) -> dict[str, list[Path]]:
    with (root / "crates" / "layers.toml").open("rb") as handle:
        homes = tomllib.load(handle)["home"]
    return {capability: [root / folder for folder in ([folders] if isinstance(folders, str) else folders)]
            for capability, folders in homes.items()}


def _code(path: Path) -> str:
    return _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub("", path.read_text(encoding="utf-8")))


def home_problems(root: Path) -> list[str]:
    """Return each use of a confined capability outside its home, as `capability: file:line`."""
    homes = _homes(root)
    problems = [f"{capability} has no pattern to look for" for capability in homes if capability not in CAPABILITY_USES]
    for source in sorted((root / "crates").rglob("*.rs")):
        code = _code(source)
        for capability, pattern in CAPABILITY_USES.items():
            home = homes.get(capability, [])
            if any(source.is_relative_to(folder) for folder in home):
                continue
            named = " or ".join(str(folder.relative_to(root)) for folder in home) or "any home"
            for match in pattern.finditer(code):
                line = code.count("\n", 0, match.start()) + 1
                problems.append(f"{capability}: {source.relative_to(root)}:{line} uses {match.group(0).strip()!r} "
                                f"outside {named}")
    return problems


class EachCapabilityStaysInItsHome(unittest.TestCase):

    def test_the_workspace_keeps_each_capability_in_its_home(self):
        self.assertEqual(home_problems(REPO_ROOT), [])


class EachHomeCatchesItsViolation(unittest.TestCase):

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "crates").mkdir()
        shutil.copyfile(REPO_ROOT / "crates" / "layers.toml", self.root / "crates" / "layers.toml")

    def _write(self, relative: str, code: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code)

    def _caught(self, code: str) -> list[str]:
        self._write("crates/saw-engine/src/lib.rs", code)
        return home_problems(self.root)

    def test_each_way_of_running_a_program_is_caught(self):
        for code in ("use std::process::Command;",
                     "use std::{fs, process};",
                     "use std::{fs, os::unix::fs::symlink, process::Command};",
                     "use std::process as run;",
                     "use ::std::process;",
                     "fn f() { std::process::Command::new(\"git\"); }",
                     "fn f() { Command::new(\"curl\"); }",
                     "fn f() { unsafe { libc::execvp(p, a) }; }",
                     "fn f() { unsafe { libc::fork() }; }",
                     "fn f() { unsafe { libc::posix_spawnp(a, b, c, d, e, f) }; }",
                     "fn f() { unsafe { libc::system(c) }; }",
                     "fn f() { unsafe { CreateProcessW(a) }; }",
                     "fn f() { unsafe { ShellExecuteW(a) }; }"):
            with self.subTest(code=code):
                self.assertTrue(self._caught(code), code)

    def test_each_way_of_building_a_git_command_is_caught(self):
        for code in ("fn f() { saw_git::Request::new(c, r, a); }",
                     "use saw_git::{Folders, Git, Request};",
                     "use saw_git::{\n    Folders,\n    prepare,\n};",
                     "use saw_git::contexts::Context;",
                     "use saw_git::{history::GitHistory, Context};",
                     "fn f() { run(Context::Untrusted); }",
                     "fn f() { run(Context :: SawOwned); }",
                     "fn f() { run(Context::OperatorPush); }",
                     "fn f() { run(Context::OperatorConfig); }",
                     "use saw_git as git;",
                     "use saw_git::{self as git, Folders};",
                     "use saw_git::*;",
                     "use saw_git::inside_a_repository::*;"):
            with self.subTest(code=code):
                self.assertEqual([problem.split(":")[0] for problem in self._caught(code)], ["git_commands"], code)

    def test_each_way_of_starting_a_program_through_the_runner_is_caught(self):
        for code in ("fn f() { saw_platform::programs::run(&invocation); }",
                     "use saw_platform::programs::{self, Invocation};",
                     "use saw_platform::programs::{\n    Finished,\n    run,\n};",
                     "fn f() { programs::run_on_terminal(&invocation); }",
                     "use saw_platform::programs::SystemRunner;",
                     "fn f() { let r = SystemRunner { timeout }; }",
                     "fn f() { saw_platform::programs::streaming::start(&invocation); }",
                     "use saw_platform::programs::streaming::{Streaming, start};",
                     "use saw_platform::programs as run;",
                     "use saw_platform::programs::{self as run};"):
            with self.subTest(code=code):
                self.assertEqual([problem.split(":")[0] for problem in self._caught(code)], ["program_runs"], code)

    def test_each_way_of_reaching_the_network_is_caught(self):
        for code in ("use std::net::TcpStream;", "use std::{io, net};", "use std::net as wire;", "fn f() { TcpListener::bind(a); }", "fn f() { UdpSocket::bind(a); }",
                     "fn f() { unsafe { libc::socket(a, b, c) }; }"):
            with self.subTest(code=code):
                self.assertTrue(self._caught(code), code)

    def test_each_way_of_building_a_regex_is_caught(self):
        for code in ("use regex::Regex;", "fn f() { Regex::new(p); }", "fn f() { RegexBuilder::new(p); }"):
            with self.subTest(code=code):
                self.assertTrue(self._caught(code), code)

    def test_signatures_loaded_outside_the_policy_are_caught(self):
        for code in ("fn f() { saw_detect::signatures::load_signatures(None); }", "fn f() { signatures_from_text(t); }"):
            with self.subTest(code=code):
                self.assertTrue(self._caught(code), code)

    def test_the_report_names_the_file_and_line(self):
        self.assertEqual(self._caught("//! doc\n\nuse std::process::Command;\n"),
                         ["external_programs: crates/saw-engine/src/lib.rs:3 uses 'std::process' "
                          "outside crates/saw-platform/src/programs"])

    def test_a_capability_inside_its_home_is_allowed(self):
        self._write("crates/saw-platform/src/programs/mod.rs", "use std::process::Command;\n")
        self._write("crates/saw-platform/src/network/mod.rs", "use std::net::TcpListener;\n")
        self._write("crates/saw-utils/src/patterns/mod.rs", "use regex::Regex;\n")
        self._write("crates/saw-engine/src/policy/mod.rs", "fn f() { load_signatures(None); }\n")
        self._write("crates/saw-detect/src/signatures/loading.rs", "pub fn load_signatures(p: P) {}\n")
        self._write("crates/saw-git/src/lib.rs", "fn f() { programs::run(&Request::new(Context::Untrusted, r, a)); }\n")
        self._write("crates/saw-git/tests/git.rs", "use saw_git::*;\nuse saw_git::{Context, Request, prepare};\n")
        self._write("crates/saw-platform/src/elevate.rs", "fn f() { programs::run(&Invocation::default()); }\n")
        self._write("crates/saw-platform/tests/programs.rs",
                    "use saw_platform::programs::{Invocation, SystemRunner, run};\n")
        self.assertEqual(home_problems(self.root), [])

    def test_a_capability_in_another_home_is_caught(self):
        self._write("crates/saw-platform/src/network/mod.rs", "use std::process::Command;\n")
        self.assertEqual(len(home_problems(self.root)), 1)

    def test_running_git_or_a_program_from_another_crate_is_caught(self):
        self._write("crates/saw-detect/src/lib.rs", "use saw_git::Request;\n")
        self._write("crates/saw-cli/src/main.rs", "use saw_platform::programs::run;\n")
        self.assertEqual(sorted(problem.split(":")[0] for problem in home_problems(self.root)),
                         ["git_commands", "program_runs"])

    def test_named_git_operations_and_look_alike_types_are_not_caught(self):
        self.assertEqual(self._caught("use saw_git::{Folders, Git, Pass};\nuse saw_git::history::GitHistory;\n"
                                      "use saw_git::inside_a_repository::is_bare_repository;\n"
                                      "use saw_platform::programs::streaming::Streaming;\n"
                                      "use saw_platform::programs::{ExitCode, Finished};\n"
                                      "use saw_model::request::Request;\nfn f(r: crate::Request) {}\n"
                                      "use saw_utils::invocation::{Invocation, resolve_invocation};\n"
                                      "fn g() { let c = Context::new(); runner.run(&argv); start(); }\n"
                                      "fn h() { programs::running(); streaming::started(); }\n"), [])

    def test_comments_and_names_that_only_look_alike_are_not_caught(self):
        self.assertEqual(self._caught("// std::process::Command is run by the platform crate\n"
                                      "/* regex::Regex */\nfn file_system(x: u8) -> u8 { x }\n"
                                      "fn process_name() {}\nfn subnet_mask() {}\n"), [])


if __name__ == "__main__":
    unittest.main()
