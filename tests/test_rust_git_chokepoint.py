"""saw-git's git chokepoint runs each of its registered calls exactly as main's does: the same refusals,
and for an allowed call the same arguments, environment and folder, and it refuses every other command."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.lib.git import allowlist, contexts, owned
import importlib
from tests.support.operator_config_reads import refused_outside_a_repository
from tests.support.registered_git_calls import (hardened_in_the_rebuild, made_by_main,
                                                reads_the_operators_settings_in_the_rebuild, refused_in_the_rebuild)
from tests.support.rust_probe import built_example

git_run = importlib.import_module("stayawake.lib.git.run")

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTEXTS = {"UNTRUSTED": contexts.UNTRUSTED, "SAW_OWNED": contexts.SAW_OWNED,
            "OPERATOR_PUSH": contexts.OPERATOR_PUSH, "OPERATOR_CONFIG": contexts.OPERATOR_CONFIG}
ARGS = [
    ["cat-file", "-p", "HEAD"], ["cat-file", "--textconv", "HEAD:a"], ["log", "--format=%H"],
    ["log", "--show-signature"], ["log", "--format=%G?"], ["diff", "HEAD"], ["diff", "a", "b"], ["diff", "a..b"],
    ["diff", "--no-index", "a", "b"], ["show", "HEAD"], ["config", "--get", "user.name"], ["config", "--add", "a.b", "c"],
    ["config", "user.name"], ["rev-parse", "--git-path", "hooks"], ["rev-parse", "HEAD"], ["ls-files", "-m"],
    ["ls-files", "-z"], ["read-tree", "HEAD"], ["update-index", "--add", "--cacheinfo", "100644,abc,a"],
    ["update-index", "--add", "a"], ["hash-object", "-w", "a"], ["hash-object", "--no-filters", "a"],
    ["tag", "-l"], ["tag", "-a", "v1"], ["symbolic-ref", "HEAD"], ["symbolic-ref", "HEAD", "refs/heads/x"],
    ["remote", "get-url", "origin"], ["remote", "add", "x", "y"], ["worktree", "list"], ["worktree", "add", "x"],
    ["checkout", "x"], ["merge", "x"], ["fetch", "origin"], ["pull"], ["push", "origin", "main"], ["clone", "u", "d"],
    ["ls-remote", "u"], ["ls-remote", "--get-url", "origin"], ["credential", "fill"], ["credential", "approve"], ["version"],
    ["-c", "core.pager=less", "log"], ["-c", "user.name=x", "log"], ["-c", "hook.pre-push.command=x", "log"],
    ["-c", "includeIf.x.path=y", "log"], ["--config-env=a.b=C", "log"], ["--literal-pathspecs", "ls-files"], ["-p"],
]
ARGS += [args for calls in made_by_main().values() for args in calls if args not in ARGS]
ENVS = [None, {"PATH": "/usr/bin:/bin"},
        {"PATH": "/usr/bin", "GIT_DIR": "/elsewhere", "GIT_INDEX_FILE": "/tmp/index", "GIT_CONFIG_PARAMETERS": "'a.b'='c'",
         "GIT_CONFIG_GLOBAL": "/tmp/g", "GIT_AUTHOR_NAME": "a", "SAW_GOVERN_SYSTEM": "1", "SAW_GOVERN_HOLDING": "/h"}]
NAMED = [None, {"GIT_DIR": "/repo/.git", "GIT_WORK_TREE": "/repo", "GIT_NAMESPACE": "n",
                "GIT_CONFIG_PARAMETERS": "'a.b'='c'", "GIT_CONFIG_GLOBAL": "/tmp/g"}]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheGitChokepointMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-git", "git_prepared")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="git-chokepoint-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.hooks, self.neutral = self.work / "hooks", self.work / "neutral" / "dir"
        self.hooks.mkdir()
        self.neutral.mkdir(parents=True)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        for name, value in (("_hooks_dir", self.hooks), ("_neutral_dir", self.neutral)):
            patcher = mock.patch.object(contexts, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(allowlist, "RAISE_ON_REFUSAL", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _main(self, case: dict) -> dict:
        repo = case["repo"]
        if case["owned"]:
            owned.own(repo)
        try:
            with mock.patch.dict(os.environ, case["inherited"], clear=True):
                prepared = git_run._prepare(repo, list(case["args"]), case["env"], CONTEXTS[case["context"]],
                                            case["named"])
                if prepared is not None and reads_the_operators_settings_in_the_rebuild(case["context"], case["args"]):
                    operator_env = git_run.child_env(CONTEXTS[case["context"]], case["env"], operator_scopes=True,
                                                     repository_less=repo is None, named=case["named"])
                    prepared = (prepared[0], operator_env, prepared[2])
            if prepared is None:
                return {"no_git": True}
            argv, env, cwd = prepared
            return {"argv": hardened_in_the_rebuild(case["context"], argv), "env": env, "cwd": cwd}
        except allowlist.GitRefused as refused:
            return {"refused": str(refused)}
        finally:
            owned.disown(repo) if repo else None

    def _compare(self, cases: list[dict]) -> list[dict]:
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(cases))
        answers = []
        for case, line in zip(cases, printed):
            with self.subTest(context=case["context"], repo=bool(case["repo"]), owned=case["owned"], args=case["args"],
                              env=sorted(case["env"]) if case["env"] else None, named=bool(case["named"]),
                              path=case["inherited"].get("PATH")):
                rust = json.loads(line)
                rebuilt = refused_in_the_rebuild(case["context"], case["args"]) or refused_outside_a_repository(case, case["inherited"])
                self.assertEqual(rust, {"refused": rebuilt} if rebuilt else self._main(case))
                answers.append(rust)
        return answers

    def test_every_case_is_prepared_as_main_prepares_it(self):
        cases = [{"context": name, "repo": repo, "owned": owned_, "args": args, "env": env, "named": named,
                  "inherited": dict(os.environ), "hooks": str(self.hooks), "neutral": str(self.neutral)}
                 for name in CONTEXTS for repo, owned_ in ((None, False), (str(self.repo), True), (str(self.repo), False))
                 for args in ARGS for env in ENVS for named in NAMED]
        answers = self._compare(cases)
        admitted = {(case["context"], tuple(case["args"])) for case, answer in zip(cases, answers) if "argv" in answer}
        registered = {(context, tuple(args)) for context, calls in made_by_main().items() for args in calls}
        self.assertEqual(registered - admitted, set())
        self.assertEqual({context for context, _ in admitted}, set(made_by_main()))

    @unittest.skipUnless(os.name == "posix" and git_run.real_git(), "builds git stand-ins with symbolic links")
    def test_git_is_found_on_path_as_main_finds_it(self):
        real = Path(git_run.real_git()).resolve()
        folders = {name: self.work / "path" / name
                   for name in ("named", "marked", "folder", "unrunnable", "dangling", "real")}
        for folder in folders.values():
            folder.mkdir(parents=True)
        (folders["named"] / "saw-git-standin").write_text("#!/bin/sh\n")
        (folders["named"] / "saw-git-standin").chmod(0o755)
        (folders["named"] / "git").symlink_to(folders["named"] / "saw-git-standin")
        (folders["marked"] / "git").write_bytes(b"#!/bin/sh\n# saw-govern-standin\n")
        (folders["marked"] / "git").chmod(0o755)
        (folders["folder"] / "git").mkdir()
        (folders["unrunnable"] / "git").write_text("#!/bin/sh\n")
        (folders["unrunnable"] / "git").chmod(0o644)
        (folders["dangling"] / "git").symlink_to(self.work / "nowhere")
        (folders["real"] / "git").symlink_to(real)
        standins = [str(folders[name]) for name in ("named", "marked", "folder", "unrunnable", "dangling")]
        paths = [os.pathsep.join(standins + [str(folders["real"])]), os.pathsep.join(standins),
                 os.pathsep.join(["path/real", "", str(folders["marked"]), str(folders["real"])]),
                 str(folders["real"]), "", None]
        cases = [{"context": "OPERATOR_CONFIG", "repo": None, "owned": False, "args": ["config", "--global", "--list", "-z"], "env": None,
                  "named": None, "inherited": {} if path is None else {"PATH": path},
                  "hooks": str(self.hooks), "neutral": str(self.neutral)} for path in paths]
        answers = self._compare(cases)
        self.assertEqual(answers[0]["argv"][0], str(folders["real"] / "git"))
        self.assertEqual(answers[1], {"no_git": True})


if __name__ == "__main__":
    unittest.main()
