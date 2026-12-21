"""saw-act takes payload git settings and configured hooks out of a checkout as main's remediation does:
the same answer and the same settings left behind, for each branch of main's logic."""
import os
import shutil
import stat
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.remediation import git_settings
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets import LocalRepoTarget
from stayawake.bots.security.targets.base import ScanOptions
from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import ProbeCase

PAYLOAD = f"{samples.GLOBAL}['_V']='8-12';"
RUNS = f'node -e "{PAYLOAD}"'
SETTINGS_FILES = ("config", "config.worktree", ".gitconfig")


def hook(name="sync", command=RUNS, events=("pre-commit",)) -> str:
    return f'[hook "{name}"]\n\tcommand = {command}\n' + "".join(f"\tevent = {e}\n" for e in events)


HELPER = f"[credential]\n\thelper = osxkeychain\n\thelper = !{RUNS}\n\thelper = store\n"
FILTER = f'[filter "x"]\n\tclean = {RUNS}\n\tsmudge = {RUNS}\n'

# Each case: what .git/config gains, files written beside the checkout, and what the operator's own settings hold.
CASES = {
    "a payload value among others": {"config": HELPER},
    "a hook carrying a payload": {"config": hook(events=("post-checkout", "reference-transaction")) + hook("fmt", "true")},
    "a hook split across sections": {"config": f'[hook "sync"]\n\tcommand = {RUNS}\n[core]\n\tautocrlf = false\n[hook "sync"]\n\tevent = pre-commit\n'},
    "a section header in another case": {"config": f'[Hook "sync"]\n\tcommand = {RUNS}\n\tevent = pre-commit\n'},
    "a hook named after an event": {"config": hook("pre-commit")},
    "a hook with a command that is not a payload": {"config": hook() + "\tcommand = true\n"},
    "a hooks folder file": {"hook_file": "#!/usr/bin/env node\n" + PAYLOAD + "\n"},
    "a setting that only runs a payload file": {"config": "[core]\n\tfsmonitor = node evil.js\n", "files": {"project/evil.js": PAYLOAD + "\n"}},
    "a filter git requires": {"config": FILTER + "\trequired = true\n"},
    "a filter git does not require": {"config": FILTER},
    "a value in an outside include": {"config": "[include]\n\tpath = ../../outside.inc\n", "files": {"outside.inc": HELPER}},
    "a hook partly set outside": {"config": hook(events=()) + "[include]\n\tpath = ../../outside.inc\n",
                                  "files": {"outside.inc": '[hook "sync"]\n\tevent = pre-commit\n'}},
    "a file git cannot open": {"config": "[include]\n\tpath = gone/../phantom.cfg\n", "files": {"project/.git/phantom.cfg": HELPER}},
    "a value the operator also sets": {"config": HELPER, "operator": f"[credential]\n\thelper = !{RUNS}\n"},
    "a hook the operator also runs": {"config": hook(), "operator": hook(command=f'node -e "{PAYLOAD} "', events=())},
    "an included hook definition": {"config": "[include]\n\tpath = extra.inc\n", "files": {"project/.git/extra.inc": hook()}},
    "nothing confirmed": {"config": "[core]\n\tfsmonitor = true\n"},
    "a setting gone before the act": {"config": HELPER, "after_scan": "forget"},
    "no repository by the act": {"config": HELPER, "after_scan": "unmake"},
    "a submodule's own settings": {"submodule": f"[credential]\n\thelper = !{RUNS}\n"},
    "a submodule's hook of the same name": {"config": hook(), "submodule": hook()},
    "a value edit that does not land": {"config": HELPER, "after_scan": "lock"},
    "a hook edit that does not land": {"config": hook(), "after_scan": "lock"},
    "the operator's settings cannot be read": {"config": HELPER, "operator": "[core]\n\tautocrlf = false\n", "after_scan": "seal"},
    "a hook while the operator's settings cannot be read": {"config": hook(), "operator": "[core]\n\tautocrlf = false\n", "after_scan": "seal"},
}


class RemediationGitSettingsMatchMain(GitSandbox, ProbeCase):
    package = "saw-act"
    example = "remediation_git_settings_probe"

    def setUp(self):
        super().setUp()
        self.home = self.root / "home"
        self.home.mkdir()
        homed = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        homed.start()
        self.addCleanup(homed.stop)

    def build(self, case: dict) -> Path:
        """Build the checkout a case describes and return it."""
        side = self.root / "side"
        project = self.new_repo("side/project")
        self.write(project, "src/index.js", "export const greet = (n) => n;\n")
        self.commit(project, "a starting point")
        if "submodule" in case:
            library = self.new_repo("side/library")
            self.write(library, "lib.js", "export const x = 1;\n")
            self.commit(library, "a library")
            self.git(project, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "sub")
            with open(project / ".git/modules/sub/config", "a", encoding="utf-8") as fh:
                fh.write(case["submodule"])
        for relative, text in case.get("files", {}).items():
            (side / relative).parent.mkdir(parents=True, exist_ok=True)
            (side / relative).write_text(text, encoding="utf-8")
        if "hook_file" in case:
            hook_file = project / ".git/hooks/pre-commit"
            hook_file.write_text(case["hook_file"], encoding="utf-8")
            hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR)
        with open(project / ".git/config", "a", encoding="utf-8") as fh:
            fh.write(case.get("config", ""))
        return project

    def settings_left(self) -> dict:
        """Every settings file under the sandbox, with what it holds."""
        found = {}
        for here, _folders, names in os.walk(self.root):
            for name in names:
                path = Path(here) / name
                if name in SETTINGS_FILES or name.endswith((".inc", ".cfg")):
                    found[str(path.relative_to(self.root))] = path.read_bytes().decode("utf-8", "replace")
        return found

    def one_side(self, case: dict, side: str):
        """Build the case, scan it with main and have one side act on main's findings."""
        project = self.build(case)
        operator = self.home / ".gitconfig"
        if "operator" in case:
            operator.write_text(case["operator"], encoding="utf-8")
        env = {"GIT_CONFIG_GLOBAL": str(operator)} if "operator" in case else {}
        with mock.patch.dict(os.environ, env):
            findings = scan_target(LocalRepoTarget(project, "p", ScanOptions()), load_signatures(), []).findings
            if case.get("after_scan") == "forget":
                self.git(project, "config", "--unset-all", "credential.helper")
            if case.get("after_scan") == "unmake":
                shutil.rmtree(project / ".git")
            if case.get("after_scan") == "lock":
                (project / ".git").chmod(0o555)
            if case.get("after_scan") == "seal":
                operator.unlink()
                operator.mkdir()
            if side == "main":
                done = git_settings.take_out_payload_settings(project, findings, load_signatures(), ScanOptions())
                answer = {"stripped": done.stripped, "absent": done.absent, "unread": done.unread, "left_reasons": done.left_reasons,
                          "left_paths": done.left_paths, "confirmed_hook_left": done.confirmed_hook_left}
            else:
                folders = {name: str(self.root / name) for name in ("empty-hooks", "neutral")}
                for folder in folders.values():
                    os.makedirs(folder, exist_ok=True)
                answer = self.probe([{"root": str(project), "home": str(self.home), "hooks": folders["empty-hooks"],
                                      "neutral": folders["neutral"], "findings": [f.to_dict() for f in findings]}])[0]
        if case.get("after_scan") == "lock":
            (project / ".git").chmod(0o755)
        if operator.is_dir():
            operator.rmdir()
        left = self.settings_left()
        shutil.rmtree(self.root / "side")
        operator.unlink(missing_ok=True)
        return answer, left

    def test_each_case_leaves_the_same_answer_and_settings(self):
        for name, case in CASES.items():
            with self.subTest(name):
                main = self.one_side(case, "main")
                self.assertEqual(main, self.one_side(case, "rust"))
                if name != "nothing confirmed":
                    self.assertNotEqual({"stripped": [], "absent": [], "unread": [], "left_reasons": [], "left_paths": [],
                                         "confirmed_hook_left": False}, main[0], "the case must reach the remediation")


if __name__ == "__main__":
    unittest.main()
