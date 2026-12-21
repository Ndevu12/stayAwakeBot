"""The engine scans each local target some patterns name as main's worker scans it: the same findings,
gaps and notes for a repository, a repository with no working tree, a folder that is not a
repository, a named file, a folder with nothing to read and a path cut below a workflow folder."""
import os
import shutil
import sys
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.local_scans import mains_scans, rusts_scans
from tests.support.planner_trees import build_tree, write
from tests.support.editor_task_cases import write_task_cases
from tests.support.rust_probe import built_example

TRACKED_KIT = "node_modules/kit/"


def uncounted(summary: dict | None, findings: list[dict]) -> dict | None:
    """Take some findings out of a result's summary counts."""
    if summary is None:
        return None
    counted = {**summary, "total": summary["total"] - len(findings)}
    for key, field in (("by_severity", "severity"), ("by_category", "category"), ("by_confidence", "confidence")):
        counts = dict(summary.get(key, {}))
        for finding in findings:
            name = finding.get(field)
            counts[name] = counts.get(name, 0) - 1
            if counts[name] == 0:
                del counts[name]
        counted[key] = counts
    return counted


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class LocalTargetsAreScannedAsMainScansThem(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "scan_local_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()

    def both(self, *paths, dated: bool = False, tracked_main_leaves_out: str = "") -> list[dict]:
        """Scan what some paths name with main's worker and with the engine, and require the same
        results, apart from the engine's findings in a tracked folder main leaves out by name."""
        patterns = [str(path) for path in paths]
        main = mains_scans(patterns, str(self.home), dated=dated)
        rusts = rusts_scans(self.tool, patterns, str(self.home), dated=dated)
        if tracked_main_leaves_out:
            rusts = self.without_findings_under(main, rusts, tracked_main_leaves_out)
        self.assertEqual(main, rusts)
        return main

    def without_findings_under(self, mains: list[dict], results: list[dict], folder: str) -> list[dict]:
        """Drop the engine's findings under a folder where main has none there, with their counts,
        requiring at least one."""
        kept, dropped = [], 0
        for main, result in zip(mains, results):
            in_folder = lambda finding: str(finding.get("path", "")).startswith(folder)
            under = [] if any(in_folder(finding) for finding in main["findings"]) else [
                finding for finding in result["findings"] if in_folder(finding)]
            dropped += len(under)
            kept.append({**result, "findings": [finding for finding in result["findings"] if finding not in under],
                         "summary": uncounted(result.get("summary"), under)})
        self.assertTrue(dropped, f"the engine found nothing in the tracked {folder} main leaves out")
        return kept

    def infected_repository(self, name: str = "work"):
        """Make a repository holding the infected sample, a left-out folder and a hook that runs a
        loader, committed. Takes its name. Returns it."""
        repository = self.new_repo(name)
        samples.write_infected_project(repository / "app")
        self.write(repository, "node_modules/kit/index.js", samples.loader_line() + "\n")
        self.commit(repository, "files")
        self.write(repository, ".git/hooks/pre-commit", samples.marked_loader("id"))
        (repository / ".git" / "hooks" / "pre-commit").chmod(0o755)
        return repository

    def test_a_repository_is_scanned_as_main_scans_it(self):
        [main] = self.both(self.infected_repository(), tracked_main_leaves_out=TRACKED_KIT)
        self.assertTrue(main["findings"])

    def test_findings_are_dated_as_main_dates_them(self):
        [main] = self.both(self.infected_repository(), dated=True, tracked_main_leaves_out=TRACKED_KIT)
        self.assertTrue(any(finding.get("went_in") for finding in main["findings"]))

    def test_a_repository_with_no_working_tree_is_read_from_head(self):
        stored = self.owned(self.root / "stored.git")
        self.git(self.root, "clone", "-q", "--bare", str(self.infected_repository()), str(stored))
        [main] = self.both(stored, tracked_main_leaves_out=TRACKED_KIT)
        self.assertTrue(main["findings"])

    def test_a_folder_that_is_not_a_repository(self):
        folder = self.owned(self.root / "loose")
        samples.write_infected_project(folder / "app")
        write(folder / "node_modules" / "kit" / "index.js", samples.loader_line() + "\n")
        [main] = self.both(folder)
        self.assertTrue(main["findings"])
        self.assertTrue(main["notes"])

    def test_named_files_get_only_the_checks_that_answer_about_one_file(self):
        repository = self.infected_repository()
        editor = write_task_cases(self.new_repo("editor"))
        self.commit(editor, "tasks")
        loose = write(self.root / "loose" / "run.js", samples.loader_line() + "\n")
        main = self.both(repository, editor, repository / "app" / "package.json",
                         repository / "node_modules" / "kit" / "index.js", editor / ".vscode" / "tasks.json", loose,
                         tracked_main_leaves_out=TRACKED_KIT)
        found = [{finding["signature_id"] for finding in result["findings"]} for result in main]
        self.assertIn("git-exec-payload", found[0])
        self.assertIn("vscode-task-runs-payload-script", found[1])
        self.assertFalse({"git-exec-payload", "vscode-task-runs-payload-script"} & set().union(*found[2:]))

    def test_a_folder_with_nothing_to_read_carries_no_verdict(self):
        empty = self.owned(self.root / "empty")
        (empty / "inner").mkdir(parents=True)
        os.mkfifo(empty / "pipe")
        [main] = self.both(empty)
        self.assertTrue(main["error"])

    def test_a_path_cut_below_a_workflow_folder_is_not_called_clean(self):
        workflows = self.owned(self.root / "loose" / ".github" / "workflows")
        write(workflows / "ci.yml", "on: push\njobs: {}\n")
        [main] = self.both(workflows)
        self.assertTrue(main["error"])

    def write_names_written_alike(self, folder):
        """Write a confirmed loader under names that differ from a decoy's in bytes that are not UTF-8 or in U+FFFD."""
        for name, text in ((b"a\xff.js", samples.loader_line()), (b"a\xfe.js", "module.exports = 1;\n"),
                           ("a\ufffd.js".encode(), "module.exports = 2;\n"), (b"d\xfe/x.js", "module.exports = 3;\n"),
                           (b"d\xff/x.js", samples.loader_line())):
            write(folder / os.fsdecode(name), text + "\n")

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_a_marker_behind_a_name_written_alike_is_found_at_the_path_main_names_it_by(self):
        folder = self.owned(self.root / "alike")
        self.write_names_written_alike(folder)
        [main] = self.both(folder)
        found = {finding["path"] for finding in main["findings"]}
        self.assertTrue({os.fsdecode(b"a\xff.js"), os.fsdecode(b"d\xff/x.js")} <= found, found)
        self.assertFalse(main.get("error"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_a_repository_with_no_working_tree_reads_each_name_written_alike(self):
        repository = self.new_repo("alike")
        self.write_names_written_alike(repository)
        self.commit(repository, "names")
        stored = self.owned(self.root / "alike.git")
        self.git(self.root, "clone", "-q", "--bare", str(repository), str(stored))
        [main] = self.both(stored)
        found = {finding["path"] for finding in main["findings"]}
        self.assertTrue({os.fsdecode(b"a\xff.js"), os.fsdecode(b"d\xff/x.js")} <= found, found)

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_a_payload_beside_a_kept_copy_named_alike_stays_a_payload(self):
        for byte in (b"\xfe", b"\x80", b"\xff"):
            with self.subTest(byte=byte):
                repository = self.new_repo(f"kept-{byte.hex()}")
                self.write(repository, "a\ufffd.js", "module.exports = 1;\n")
                self.commit(repository, "one")
                self.write(repository, "a\ufffd.js", "module.exports = 9;\n")
                self.commit(repository, "two")
                self.write(repository, ".saw/rollback/a\ufffd.js", "module.exports = 1;\n")
                self.write(repository, os.fsdecode(b".saw/rollback/a" + byte + b".js"), samples.loader_line() + "\n")
                [main] = self.both(repository)
                self.assertTrue(main["infected"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_a_payload_never_committed_is_not_dated_from_a_file_named_alike(self):
        repository = self.new_repo("dating")
        self.write(repository, "lib/x\ufffd.js", "module.exports = 1;\n")
        self.commit(repository, "old")
        self.write(repository, "other.txt", "x\n")
        self.commit(repository, "later")
        self.write(repository, os.fsdecode(b"lib/x\xff.js"), samples.loader_line() + "\n")
        [main] = self.both(repository, dated=True)
        self.assertTrue(main["findings"])
        self.assertTrue(all(finding.get("went_in") is None for finding in main["findings"]))

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_findings_in_folders_named_alike_are_dated_and_noted_by_their_own_names(self):
        repository = self.new_repo("tasks")
        write_task_cases(repository / "tasks\ufffd")
        samples.write_infected_project(repository / "inf\ufffd")
        self.commit(repository, "committed")
        for name in (b"tasks\xff", b"tasks\xfe"):
            write_task_cases(repository / os.fsdecode(name))
        for name in (b"inf\xff", b"inf\xfe", b"inf\x80\x80"):
            samples.write_infected_project(repository / os.fsdecode(name))
        [main] = self.both(repository, dated=True)
        self.assertTrue(main["findings"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_links_named_alike_are_each_found_by_their_own_name(self):
        folder = self.owned(self.root / "links")
        (folder / "k").mkdir(parents=True)
        (self.root / "outside" / "tools").mkdir(parents=True)
        for name in (b"l\xff", b"l\xfe"):
            os.symlink(b"../outside/tools", os.path.join(os.fsencode(folder), name))
        for name in (b"a\xff", b"a\xfe", "a\ufffd".encode()):
            os.symlink(b"../../.ssh/authorized_keys", os.path.join(os.fsencode(folder / "k"), name))
        [main] = self.both(folder)
        found = {finding["path"] for finding in main["findings"]}
        self.assertTrue({os.fsdecode(b"l\xff"), os.fsdecode(b"l\xfe"), os.fsdecode(b"k/a\xff")} <= found, found)

    @unittest.skipUnless(sys.platform.startswith("linux"), "this system keeps every file name as text")
    def test_findings_are_listed_in_the_order_main_sorts_their_paths(self):
        folder = self.owned(self.root / "order")
        for name in ("inf\ufffd".encode(), b"inf\xff", b"inf\xfe", b"inf\x80\x80"):
            samples.write_infected_project(folder / os.fsdecode(name))
        [main] = self.both(folder)
        self.assertTrue(main["findings"])

    def test_every_target_a_tree_holds(self):
        tree = build_tree(self)
        samples.write_infected_project(tree / "plain" / "x" / "y" / "app")
        samples.write_infected_project(tree / "plain" / "app")
        main = self.both(tree, tree / "plain", tree / "mirror.git", tree / "partial")
        self.assertGreater(len(main), 4)

    def clean_bare_clone(self, name: str) -> tuple:
        """Make a bare clone of a repository holding one clean file. Takes its name. Returns the clone
        and its commit's id."""
        source = self.new_repo(f"{name}-source")
        self.write(source, "README.md", "clean\n")
        self.commit(source, "clean")
        stored = self.owned(self.root / f"{name}.git")
        self.git(self.root, "clone", "-q", "--bare", str(source), str(stored))
        return stored, self.rev(source)

    def payload_on_disk_is_found(self, folder):
        """Write the loader sample into a folder, scan it with main's worker and with the engine,
        and require the same results with the loader found. Takes the folder."""
        write(folder / "index.js", samples.loader_line() + "\n")
        [main] = self.both(folder)
        self.assertTrue(any(str(finding.get("path", "")).endswith("index.js") for finding in main["findings"]), main)

    def test_a_folder_whose_head_holds_an_upper_case_id_is_read_from_disk(self):
        stored, commit = self.clean_bare_clone("upper")
        (stored / "HEAD").write_text(commit.upper() + "\n")
        self.payload_on_disk_is_found(stored)

    def test_a_folder_whose_head_holds_an_id_and_more_is_read_from_disk(self):
        stored, commit = self.clean_bare_clone("longer")
        (stored / "HEAD").write_text(commit + "X\n")
        self.payload_on_disk_is_found(stored)

    def test_a_folder_whose_commondir_holds_a_nul_is_read_from_disk(self):
        """Main's worker stops with an error at the NUL: the engine's reading alone is checked."""
        _, commit = self.clean_bare_clone("common")
        linked = self.owned(self.root / "linked")
        linked.mkdir()
        (linked / "HEAD").write_text(commit + "\n")
        (linked / "commondir").write_bytes(b"../common.git\0junk\n")
        write(linked / "index.js", samples.loader_line() + "\n")
        [rust] = rusts_scans(self.tool, [str(linked)], str(self.home))
        self.assertTrue(any(str(finding.get("path", "")).endswith("index.js") for finding in rust["findings"]), rust)


if __name__ == "__main__":
    unittest.main()
