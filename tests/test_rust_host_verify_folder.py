"""saw-domains content-verifies a suspect folder as main's `verify_dir` does: the same markers, coverage and errors on
the same clean, suspicious and infected folders, and the host checks that read a verification answer alike."""
import json
import os
import shutil
import subprocess
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from stayawake.bots.security import verify
from stayawake.bots.security.hygiene import app_bundle
from stayawake.bots.security.signatures import load_signatures
from tests.support import samples
from tests.support.config_secret_cases import write_config_secret_cases
from tests.support.dependency_audit_cases import built_database, every_ecosystem
from tests.support.editor_task_cases import write_task_cases
from tests.support.gitrepo import GitSandbox
from tests.support.lone_surrogate_cases import write_lone_surrogate_cases
from tests.support.matcher_findings import PACKED
from tests.support.rust_probe import REPO_ROOT, built_example
from tests.support.structural_cases import write_structural_cases
from tests.support.symlink_cases import write_symlink_cases
from tests.support.workflow_cases import write_workflow_cases

CAN_CHMOD = hasattr(os, "geteuid") and os.geteuid() != 0
ANSWER_CHANGING = ("HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "CI", "GITHUB_ACTIONS",
                   "PREFIX", "NODE_PREFIX", "npm_config_prefix", "PYTHONHOME", "VIRTUAL_ENV", "GIT_DIR", "GIT_WORK_TREE",
                   "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
                   "GIT_CEILING_DIRECTORIES")
APPENDED = b"module.exports = 1;\n" + b" " * 60 + b"x" * 50 + b"\n"
FIELDS = ("files", "markers", "scanned_clean", "too_large", "partial", "error", "unread")


def _confirmed_payload() -> str:
    return f"const x = String.{samples.FROM_CHAR_CODE}(127) + String.{samples.FROM_CHAR_CODE}(127); {samples.joined('ev', 'al')}(x);"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo")
class VerifyFolderMatchesMain(GitSandbox):
    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-domains", "host_verify_folder_probe")

    def setUp(self):
        super().setUp()
        self.work = self.root / "verify"
        self.work.mkdir()
        self.home, self.advisories = self.work / "home", self.work / "advisories"
        self.home.mkdir()
        (self.work / "config.yml").write_text("", encoding="utf-8")

    def environment_from(self, variables) -> dict:
        """Build the environment both sides verify in: the suite's own, less what changes an answer, with a
        sandboxed home and advisory database. Takes the suite's variables. Returns the environment."""
        kept = {key: value for key, value in variables.items()
                if key not in ANSWER_CHANGING and not key.startswith(("SAW_", "STAYAWAKE"))}
        return dict(kept, HOME=str(self.home), SAW_ADVISORY_CACHE_DIR=str(self.advisories))

    def put(self, relative: str, data) -> Path:
        path = self.work / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return path

    def locked(self, path: Path) -> None:
        if CAN_CHMOD:
            path.chmod(0)
            self.addCleanup(path.chmod, 0o755)

    def rusts(self, requests: list[dict]) -> list:
        environment = self.environment_from(os.environ)
        lines = subprocess.run([str(self.tool), str(self.work / "config.yml")], input="\n".join(json.dumps(r) for r in requests),
                               capture_output=True, text=True, check=True, cwd=self.work, env=environment).stdout.split("\n")[:-1]
        self.assertEqual(len(lines), len(requests))
        return [json.loads(line) for line in lines]

    def mains(self, request: dict):
        with mock.patch.dict(os.environ, self.environment_from(os.environ), clear=True):
            if request["ask"] == "app_bundles":
                bases = request["bases"]
                with mock.patch.object(app_bundle, "_bundle_bases", lambda: [Path(p) for p in bases["bundles"]]), \
                        mock.patch.object(app_bundle, "_packaged_bases", lambda: []), \
                        mock.patch.object(app_bundle, "_data_bases", lambda: [Path(p) for p in bases["data"]]):
                    return json.dumps([issue.to_dict() for issue in app_bundle.check_app_bundles(verify=True)])
            verdict = verify.verify_dir(request["path"], max_files=request.get("max_files", verify.DEFAULT_MAX_FILES))
        answer = {name: getattr(verdict, name) for name in FIELDS}
        if request["ask"] == "artifact_scan":
            del answer["error"]
        return answer

    def assertSameAsMain(self, requests: list[dict]) -> list:
        mains = [self.mains(request) for request in requests]
        for request, rust, main in zip(requests, self.rusts(requests), mains):
            with self.subTest(ask=request["ask"], path=request.get("path", "")[len(str(self.work)):]):
                self.assertEqual(rust, main)
        return mains

    def suspect_folders(self) -> list[Path]:
        """Write the folders verified: main's own verify cases, the sample projects, the matchers' cases and folders
        holding what the walk must not open or cannot read."""
        tree = lambda name: self.put(f"{name}/package.json", '{"name":"x","version":"1.0.0"}').parent  # noqa: E731
        folders = []
        evil = tree("node-modules-payload")
        self.put("node-modules-payload/node_modules/evil/index.js", _confirmed_payload())
        clean = tree("clean-tree")
        self.put("clean-tree/node_modules/lib/index.js", "module.exports = function (a, b) { return a + b; };\n")
        minified = tree("minified")
        self.put("minified/node_modules/big/min.js", "var a=function(b,c){return b+c};" * 500)
        many = tree("many")
        for index in range(6):
            self.put(f"many/node_modules/f{index}.js", "x")
        outside = self.put("outside/evil.js", _confirmed_payload()).parent
        escaping = tree("escaping")
        os.symlink(outside, escaping / "pkg")
        middle = tree("middle")
        self.put("middle/blob.dat", "A" * 1_500_000 + _confirmed_payload() + "B" * 1_500_000)
        large = tree("large-data")
        self.put("large-data/blob.dat", "A" * 3_000_000)
        source = tree("large-source")
        self.put("large-source/big.js", "var a = 1;\n" * 250_000)
        within = tree("within")
        self.put("within/real/index.js", "module.exports = 1;\n")
        os.symlink(within / "real", within / "link")
        dangling = tree("dangling")
        os.symlink(dangling / "does-not-exist", dangling / "dead.js")
        fifo = tree("fifo")
        os.mkfifo(fifo / "pipe.js")
        opaque = tree("opaque")
        self.put("opaque/lib.wasm", b"\x00asm" + bytes(range(256)))
        self.put("opaque/bundle.zip", b"PK\x03\x04" + b"\x00" * 64)
        dotgit = tree("dot-git")
        self.put("dot-git/.git/HEAD", "ref: refs/heads/main\n")
        self.put("dot-git/.git/hooks/pre-commit", samples.marked_loader())
        self.put("dot-git/sub/.git", "gitdir: ../x\n")
        waits = tree("waiting-git")
        for part in ("objects", "refs"):
            (waits / ".git" / part).mkdir(parents=True)
        self.put("waiting-git/.git/HEAD", "ref: refs/heads/main\n")
        os.mkfifo(waits / ".git" / "config")
        folders += [waits, evil, clean, minified, many, escaping, middle, large, source, within, dangling, fifo, opaque, dotgit,
                    self.work / "does-not-exist", self.put("a-file.js", "x"), self.work / "empty"]
        (self.work / "empty").mkdir()
        if CAN_CHMOD:
            secret = self.put("secret/secret.js", _confirmed_payload())
            linked = tree("linked-unreadable")
            os.symlink(secret, linked / "link.js")
            self.locked(secret)
            shut = tree("shut-subfolder")
            self.put("shut-subfolder/locked/evil.js", _confirmed_payload())
            self.locked(shut / "locked")
            unreadable = tree("unreadable-file")
            self.locked(self.put("unreadable-file/locked.js", "module.exports = 1;\n"))
            folders += [linked, shut, unreadable]
        projects = samples.write_fixtures(self.work / "projects")
        folders += [projects / "clean", projects / "infected", samples.CLEAN_PROJECT,
                    write_symlink_cases(self.work / "symlinks"), write_task_cases(self.work / "tasks"),
                    write_workflow_cases(self.work / "workflows"), write_structural_cases(self.work / "structural"),
                    write_config_secret_cases(self.work / "configs"), write_lone_surrogate_cases(self.work / "lone-surrogates")]
        packed = tree("packed")
        for relative in ("src/packed.js", "dist/bundle.js", "src/app.min.js", "node_modules/z/a.zzz", "build/x.js"):
            self.put(f"packed/{relative}", PACKED)
        self.put("packed/src/wipe.js", samples.joined("const os = require('os');\nr", "imraf(o", "s.homedir());\n"))
        self.put("packed/node_modules/q/postinstall.js", samples.loader_line())
        known_bad = next(s for s in load_signatures()["dependency-audit"] if s.get("known_bad"))["known_bad"][0]
        for name, text in every_ecosystem(known_bad).items():
            self.put(f"locked/{name}", text)
        folders += [packed, self.work / "locked", REPO_ROOT / "tests" / "bots" / "security" / "fixtures"]
        return folders

    def test_a_suspect_folder_is_verified_as_main_verifies_it(self):
        folders = self.suspect_folders()
        requests = [{"ask": "verify", "path": str(folder)} for folder in folders]
        requests += [{"ask": "verify", "path": str(self.work / "many"), "max_files": 3},
                     {"ask": "verify", "path": str(self.work / "projects"), "max_files": 5}]
        mains = self.assertSameAsMain(requests)
        self.assertTrue(any(main["markers"] for main in mains))
        self.assertTrue(any(main["scanned_clean"] for main in mains))
        self.assertTrue(any(main["too_large"] for main in mains))
        self.assertTrue(any(main["partial"] and main["unread"] for main in mains))
        self.assertTrue(any(main["error"] for main in mains))
        self.assertIn("git ls-files was not run: every git command would wait on the configuration of", mains[0]["error"])

    def test_with_an_advisory_database_a_known_bad_package_is_verified_as_main_verifies_it(self):
        built_database(self.advisories, datetime.now().astimezone().isoformat())
        known_bad = next(s for s in load_signatures()["dependency-audit"] if s.get("known_bad"))["known_bad"][0]
        for name, text in every_ecosystem(known_bad).items():
            self.put(f"locked/{name}", text)
        self.put("locked/node_modules/lib/index.js", "module.exports = 1;\n")
        self.assertSameAsMain([{"ask": "verify", "path": str(self.work / "locked")},
                               {"ask": "artifact_scan", "path": str(self.work / "locked")}])

    def test_a_repository_and_a_folder_inside_one_are_verified_as_main_verifies_them(self):
        infected = self.new_repo("verify/infected-repository")
        samples.write_infected_project(infected)
        self.write(infected, "node_modules/evil/index.js", _confirmed_payload())
        self.write(infected, "node_modules/lib/index.js", "module.exports = 1;\n")
        self.commit(infected, "files")
        clean = self.new_repo("verify/clean-repository")
        self.write(clean, "src/index.js", "module.exports = 1;\n")
        self.write(clean, "node_modules/lib/index.js", "module.exports = 2;\n")
        self.commit(clean, "files")
        merged, _sha = self.evil_merge_repo("verify/merged")
        requests = [{"ask": ask, "path": str(folder)} for ask in ("verify", "artifact_scan")
                    for folder in (infected, infected / "node_modules", infected / "node_modules" / "lib", clean,
                                   clean / "node_modules", merged)]
        mains = self.assertSameAsMain(requests)
        self.assertTrue(mains[0]["markers"])

    def test_the_host_drop_files_check_reads_a_verification_as_main_does(self):
        folders = self.suspect_folders()
        self.assertSameAsMain([{"ask": "artifact_scan", "path": str(folder)} for folder in folders])

    def test_the_application_bundle_check_verifies_modules_as_main_does(self):
        self.put("apps/Clean App/resources/app/main.js", APPENDED)
        self.put("apps/Clean App/resources/app/lib.js", "module.exports = 2;\n")
        self.put("apps/Evil App/resources/app/main.js", APPENDED)
        self.put("apps/Evil App/resources/app/index.js", _confirmed_payload())
        self.put("apps/Odd App/resources/app/main.js", APPENDED)
        os.mkfifo(self.work / "apps/Odd App/resources/app/pipe.js")
        self.put("apps/Deep App/resources/app/sub/main.js", APPENDED)
        self.put("apps/Deep App/resources/app/sub/node_modules/x/index.js", samples.loader_line())
        self.put("data/Editor/1.2/module.js", APPENDED)
        bases = {"bundles": [str(self.work / "apps")], "data": [str(self.work / "data")]}
        [answer] = self.assertSameAsMain([{"ask": "app_bundles", "bases": bases}])
        self.assertIn("marker", answer)


if __name__ == "__main__":
    unittest.main()
