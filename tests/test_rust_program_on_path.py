"""saw-platform finds a program on PATH, never in the working folder, exactly as main does."""
import itertools
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from stayawake.utils import env, onpath

REPO_ROOT = Path(__file__).resolve().parents[1]

NAMES = ["git", "", "tool", "tool.exe", "TOOL.EXE", "tool.Cmd", "/abs/tool", "/opt/tools/tool", "rel/tool", "./tool",
         "C:\\x\\tool", "C:\\x\\tool.exe", "\\\\server\\share\\tool", "sub\\tool", "D:rel\\tool", "C:/ok/git"]
PATHS = ["", ":", ".", "/usr/bin", "/usr/bin:/opt/tools/", "rel:/opt/tools", "/opt/tools//:/usr/bin",
         "C:\\x;.;\\\\server\\share", '"C:\\x";C:/ok', ";;", "D:rel;C:\\x\\", "\\\\\\x;C:\\x"]
PATHEXTS = ["", ".COM;.EXE;.BAT;.CMD", ".exe;;.Cmd", ".EXE"]
RUNNABLE = [
    [],
    ["/usr/bin/git", "/opt/tools/tool", "/opt/tools//tool", "/abs/tool", "/opt/tools/tool.exe"],
    ["C:\\x\\tool.EXE", "C:\\x\\tool.exe", "C:\\x\\tool.Cmd", "\\\\server\\share\\tool.COM", "C:\\x\\tool",
     "C:/ok\\git.EXE", "C:/ok/git.EXE", "C:\\x\\TOOL.EXE", "C:\\x\\git.CMD", "\\\\server\\share\\git.exe"],
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class ProgramOnPathMatchesMain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-platform", "--example", "program_on_path_probe"],
                       cwd=REPO_ROOT, check=True)
        cls.tool = REPO_ROOT / "target" / "debug" / "examples" / "program_on_path_probe"

    def _rust(self, cases: list[dict]) -> list:
        lines = "".join(json.dumps(case) + "\n" for case in cases)
        done = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True)
        return [json.loads(line)["found"] for line in done.stdout.splitlines()]

    def _compare(self, cases: list[dict], main: list) -> None:
        rust = self._rust(cases)
        self.assertEqual(len(rust), len(cases))
        differing = [(case, ours, theirs) for case, ours, theirs in zip(cases, rust, main) if ours != theirs]
        self.assertEqual(differing, [], f"{len(differing)} of {len(cases)} cases differ from main")

    def test_every_name_and_path_is_looked_up_as_main_looks_it_up(self):
        cases = [{"name": name, "path": path, "windows": windows, "pathext": pathext, "runnable": runnable}
                 for name, path, windows, pathext, runnable
                 in itertools.product(NAMES, PATHS, (False, True), PATHEXTS, RUNNABLE)]
        main = [onpath.find_program(case["name"], case["path"], windows=case["windows"], pathext=case["pathext"],
                                    runnable=set(case["runnable"]).__contains__) for case in cases]
        self.assertTrue(any(main) and not all(main))
        self._compare(cases, main)

    def test_a_program_in_the_working_folder_is_never_found(self):
        work = Path(tempfile.mkdtemp(prefix="on-path-")).resolve()
        self.addCleanup(shutil.rmtree, work, True)
        self.addCleanup(os.chdir, os.getcwd())
        tools, planted = work / "tools", work / "repo"
        for folder in (tools, planted, tools / "dirtool"):
            folder.mkdir(parents=True)
        for folder in (tools, planted):
            (folder / "tool").write_text("#!/bin/sh\n")
            (folder / "tool").chmod(0o755)
        (tools / "plain").write_text("")
        (tools / "plain").chmod(0o644)
        (planted / "only-here").write_text("#!/bin/sh\n")
        (planted / "only-here").chmod(0o755)
        os.chdir(planted)
        paths = [None, "", ".", ":", "repo", f".:{tools}", f"{tools}/", f":{planted}:{tools}", f"rel:{tools}",
                 f"{tools}/../tools"]
        names = ["tool", "plain", "dirtool", "sh", "only-here", "./tool", "./only-here", str(tools / "tool"),
                 str(tools / "plain"), str(planted / "only-here"), "missing", "tools/tool"]
        cases = []
        for path, name in itertools.product(paths, names):
            variables = {"LANG": "C"} if path is None else {"LANG": "C", "PATH": path}
            cases.append({"name": name, "variables": variables})
        main = []
        for case in cases:
            with env.running_in(case["variables"]):
                main.append(onpath.program_on_path(case["name"]))
        self.assertIn(str(tools / "tool"), main)
        through_relative_entries = [found for case, found in zip(cases, main)
                                    if str(planted) not in case["variables"].get("PATH", "")
                                    and not case["name"].startswith(str(planted))]
        self.assertNotIn(str(planted / "tool"), through_relative_entries)
        self.assertNotIn(str(planted / "only-here"), through_relative_entries)
        self._compare(cases, main)


if __name__ == "__main__":
    unittest.main()
