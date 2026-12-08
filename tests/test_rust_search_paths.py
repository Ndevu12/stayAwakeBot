"""saw-platform takes the working folder out of PATH, PYTHONPATH and Python's folder settings exactly
as main does."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from stayawake.utils import env

REPO_ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class SearchPathsMatchMain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-platform", "--example", "search_paths_probe"], cwd=REPO_ROOT,
                       check=True)
        cls.tool = REPO_ROOT / "target" / "debug" / "examples" / "search_paths_probe"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="search-paths-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.addCleanup(os.chdir, os.getcwd())
        self.home = self.work / "home"
        self.project = self.home / "project"
        self.sub = self.project / "sub"
        self.elsewhere = self.work / "elsewhere"
        self.keep = self.work / "saw-src"
        for folder in (self.sub, self.elsewhere, self.keep):
            folder.mkdir(parents=True)
        self.link = self.work / "link"
        self.link.symlink_to(self.project)

    def _variable_sets(self) -> list[tuple[dict, str | None]]:
        p, w = ":".join, ";".join
        home, project, sub, link, elsewhere, keep = (str(f) for f in (self.home, self.project, self.sub, self.link,
                                                                       self.elsewhere, self.keep))
        paths = [None, "", ":", ".", "bin", project, sub, link, p([elsewhere, project]),
                 p(["/usr/bin", "", project + "/../../elsewhere"]), home, str(self.work), "~/bin",
                 p(["/usr/bin", "/bin"]), elsewhere, w(["C:\\x", '"C:\\y"', ".", "\\\\server\\share", "\\\\\\x", "é:\\z"]),
                 w(['""', "", ""]), w(["D:rel", "C:/ok"])]
        python_paths = [None, "", ".", "saw-src", p(["saw-src", keep]), p(["../saw-src", "x"]), project,
                        p([sub, "/usr/lib/python"]), p([elsewhere, "rel"]), link, w([project, "C:\\py"])]
        settings = [{}, {"PYTHONHOME": p([project, "/opt"])}, {"PYTHONUSERBASE": "rel"}, {"PYTHONPYCACHEPREFIX": sub},
                    {"PYTHONHOME": ""}, {"PYTHONUSERBASE": elsewhere}, {"PYTHONHOME": "/opt:"},
                    {"PYTHONHOME": w(["C:\\h", "rel"])}]
        sets = []
        for i in range(max(len(paths), len(python_paths), len(settings))):
            variables = {"HOME": home, "LANG": "C"} if i % 5 else {"LANG": "C"}
            if i % 3 == 0:
                variables["SystemRoot"] = "C:\\Windows\\"
            for name, value in (("PATH", paths[i % len(paths)]), ("PYTHONPATH", python_paths[i % len(python_paths)])):
                if value is not None:
                    variables[name] = value
            variables.update(settings[i % len(settings)])
            sets.append((variables, keep if i % 2 else None))
        return sets

    def _main(self, case: dict) -> dict:
        with env.running_in(case["variables"]):
            path = env.path_off_the_working_directory(windows=case["windows"])
            python_path = env.python_path_off_the_working_directory(case["keep"], windows=case["windows"])
            settings = env.python_folder_settings_off_the_working_directory(windows=case["windows"])
            variables = dict(os.environ)
        return {"path": path, "python_path": python_path, "settings": settings, "variables": variables}

    def test_every_case_ends_as_it_does_on_main(self):
        cases = []
        for working in (self.project, self.sub, self.home, self.work, self.elsewhere, self.link):
            os.chdir(working)
            for windows in (False, True):
                for variables, keep in self._variable_sets():
                    cases.append({"working": os.getcwd(), "windows": windows, "keep": keep, "variables": variables})
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(cases))
        removed = 0
        for case, line in zip(cases, printed):
            with self.subTest(working=case["working"], windows=case["windows"], keep=bool(case["keep"]),
                              variables=case["variables"]):
                os.chdir(case["working"])
                rust = json.loads(line)
                self.assertEqual(rust, self._main(case))
                removed += bool(rust["path"] or rust["python_path"] or rust["settings"])
        self.assertGreater(removed, len(cases) // 2)
        self.assertLess(removed, len(cases))


if __name__ == "__main__":
    unittest.main()
