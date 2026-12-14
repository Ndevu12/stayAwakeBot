"""The engine examines with every matcher main's registry holds, each built with the real checks main
uses: the same findings, advisories and notes for an infected repository, saw's own hooks, packages an
advisory database names and a link into a package cache, with nothing stood in for on either side."""
import json
import os
import shutil
import unittest
from datetime import datetime

from stayawake.bots.security import hookscript
from stayawake.bots.security.signatures import load_signatures
from tests.support import samples
from tests.support.dependency_audit_cases import built_database, every_ecosystem
from tests.support.gitrepo import GitSandbox
from tests.support.local_scans import mains_scans, rusts_scans
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example


def _words(warning: str) -> str:
    """Return a warning without the icon it starts with. Takes the warning. Returns its words."""
    return warning.lstrip("\u26a0\ufe0f ")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class EveryMatcherExaminesAsMainsRegistry(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "scan_local_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()
        self.advisories = self.owned(self.root / "advisories")

    def both(self, *paths) -> list[dict]:
        """Scan what some paths name with main's worker and with the engine, every matcher built as
        each builds it, and require the same results and the same warnings, the toolkit's icon
        standing where main prints an emoji. Takes the paths. Returns main's results and the warnings."""
        patterns, database, printed, warned = [str(path) for path in paths], str(self.advisories), [], []
        main = mains_scans(patterns, str(self.home), advisories=database, printed=printed)
        self.assertEqual(main, rusts_scans(self.tool, patterns, str(self.home), advisories=database, warned=warned))
        self.assertEqual([_words(line) for line in warned], [_words(line) for line in printed])
        return main, printed

    def test_an_infected_repository(self):
        repository = self.new_repo("work")
        samples.write_infected_project(repository / "app")
        self.commit(repository, "files")
        self.write(repository, ".git/hooks/pre-commit", samples.marked_loader("id"))
        (repository / ".git" / "hooks" / "pre-commit").chmod(0o755)
        [main], _ = self.both(repository)
        self.assertTrue(main["findings"])

    def test_saws_own_hooks_unaltered_and_altered(self):
        repository = self.new_repo("hooked")
        self.write(repository, "README.md", "readme\n")
        self.commit(repository, "readme")
        hooks = repository / ".git" / "hooks"
        self.write(repository, ".git/hooks/post-merge", hookscript.render("post-merge", "/usr/local/bin/saw", None))
        self.write(repository, ".git/hooks/pre-push", hookscript.render("pre-push", "/usr/local/bin/saw", None) + "id\n")
        for name in ("post-merge", "pre-push"):
            (hooks / name).chmod(0o755)
        [main], _ = self.both(repository)
        self.assertEqual([finding["path"] for finding in main["findings"]], [".git/hooks/pre-push"])

    def test_packages_a_database_names(self):
        built_database(self.advisories, datetime.now().astimezone().isoformat())
        known_bad = next(s for s in load_signatures()["dependency-audit"] if s.get("known_bad"))["known_bad"][0]
        project = self.owned(self.root / "project")
        for name, text in every_ecosystem(known_bad).items():
            write(project / name, text)
        [main], _ = self.both(project)
        self.assertTrue(main["findings"])
        self.assertTrue(main["advisories"])

    def test_a_link_into_a_package_cache_and_one_out_of_the_folder(self):
        cached = self.home / ".pub-cache" / "hosted" / "pub.dev" / "kit"
        cached.mkdir(parents=True)
        project = self.owned(self.root / "linked")
        project.mkdir()
        (project / "kit").symlink_to(cached)
        (project / "out").symlink_to(self.root)
        self.both(project)

    def test_a_database_an_older_saw_saved_warns_once_for_every_target(self):
        built_database(self.advisories, datetime.now().astimezone().isoformat())
        manifest = self.advisories / "manifest.json"
        manifest.write_text(json.dumps({key: value for key, value in json.loads(manifest.read_text()).items() if key != "filter"}))
        projects = [self.owned(self.root / name) for name in ("one", "two")]
        for project in projects:
            for name, text in every_ecosystem("left-pad@1.3.0").items():
                write(project / name, text)
        _, printed = self.both(*projects)
        self.assertEqual(len(printed), 1)


if __name__ == "__main__":
    unittest.main()
