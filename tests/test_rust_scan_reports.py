"""The Rust `saw scan` delivers its report byte for byte the way main's does: the terminal report, colour
off and on, the report files in the folder `-d`, `STAYAWAKE_REPORTS_DIR` or `settings.reports_dir`
names, the full report a scan of many targets or many findings keeps, the SARIF log, the pointer at
the written report, and the folder saw keeps in place of a named one it cannot use. The infected
samples are built at runtime.

One difference is fixed in the rebuild: the status column of `latest.md` shows the render kit's icon
where main shows an emoji. Main's file is compared with its labels relabelled."""
import os
import shutil
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import entries, environment, kept_by_purpose, mains_run, reset, rusts_run
from tests.test_rust_scan_output_files import _labelled

_FLEET = 26
_MANY_FILES = 201


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class ScanReportsAreDeliveredAsMainDeliversThem(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"
        self.clean = write(self.root / "targets" / "clean" / "index.js", "console.log('hello');\n").parent
        self.infected = samples.write_infected_project(self.root / "targets" / "infected" / "app").parent

    def both(self, *argv: str, extra: dict = None, prepare=None, relabel: bool = True) -> dict:
        """Run main's `saw scan` and the Rust one on a fresh output folder each, and require the same
        streams, exit status and files. Takes the arguments, the case's variables, what to put in the
        output folder first and whether to relabel main's Markdown. Returns main's run."""
        sides = {}
        for side in ("main", "rust"):
            reset(self.out, self.kept_home)
            self.out.mkdir()
            self.home.mkdir(exist_ok=True)
            if prepare:
                prepare(self.out)
            variables = environment({**environment_for(self.home), "TMPDIR": str(self.root)}, extra or {})
            answer = (mains_run(list(argv), variables, self.out) if side == "main"
                      else rusts_run(self.probe, list(argv), variables, self.out))
            answer["kept"] = kept_by_purpose(answer, self.kept_home)
            answer["files"] = entries(self.out)
            sides[side] = answer
        if relabel:
            for found in [sides["main"]["files"], *(kept for _, kept in sides["main"]["kept"].values())]:
                for name, entry in found.items():
                    if name.endswith(".md") and entry[0] != "link":
                        entry[1] = _labelled(entry[1])
        self.assertEqual(sides["rust"], sides["main"])
        return sides["main"]

    def test_a_clean_folder_and_an_infected_project_print_the_terminal_report(self):
        self.assertEqual(self.both(str(self.clean))["status"], 0)
        infected = self.both(str(self.infected))
        self.assertEqual(infected["status"], 1)
        self.assertIn("INFECTED", infected["stdout"])

    def test_colour_is_on_when_forced_and_off_when_asked_off(self):
        coloured = self.both(str(self.infected), "-d", "reports", extra={"CLICOLOR_FORCE": "1"})
        self.assertIn("\x1b]8;;file://", coloured["stderr"])
        self.assertIn("\x1b[", coloured["stdout"])
        plain = self.both(str(self.infected), "-d", "reports", extra={"CLICOLOR_FORCE": "1", "NO_COLOR": "1"})
        self.assertNotIn("\x1b", plain["stdout"] + plain["stderr"])

    def test_the_report_files_go_where_the_command_line_the_environment_or_the_config_names(self):
        named = self.both(str(self.infected), "-d", str(self.out / "named"))
        self.assertEqual(set(named["files"]), {"named", "named/latest.json", "named/latest.md"})
        self.assertIn("A copy of this report is saved:", named["stderr"])
        self.both(str(self.infected), "-d", "./relative//reports/.")
        self.both(str(self.infected), extra={"STAYAWAKE_REPORTS_DIR": f"  {self.out / 'from-env'}  "})
        config = write(self.root / "config" / "security.yml", f"settings:\n  reports_dir: {self.out / 'set'}\n")
        self.assertIn("set/latest.json", self.both(str(self.infected), "-c", str(config))["files"])
        self.both(str(self.infected), "--json", "-d", "reports")

    def test_a_scan_of_many_targets_keeps_the_full_report(self):
        fleet = [str(write(self.root / "fleet" / f"t{n:02d}" / "index.js", "1;\n").parent) for n in range(_FLEET)]
        spilled = self.both(*fleet, "-j", "1")
        self.assertIn(f"in {_FLEET} repositories:", spilled["stderr"])
        self.assertTrue(spilled["kept"])
        self.both(*fleet, "-j", "1", "-d", "reports")

    def test_a_scan_with_many_findings_keeps_the_full_report(self):
        many = self.root / "many"
        for n in range(_MANY_FILES):
            write(many / f"f{n:03d}.js", samples.loader_line() + "\n")
        spilled = self.both(str(many))
        self.assertIn("The full report, with everything this scan found:", spilled["stderr"])

    def test_the_sarif_log_is_written_as_main_writes_it(self):
        written = self.both(str(self.infected), "--sarif", "logs/scan.sarif")
        self.assertIn("SARIF written to logs/scan.sarif", written["stderr"])

    def test_links_at_the_report_files_are_handled_as_main_handles_them(self):
        def links(out):
            (out / "reports").mkdir()
            (out / "elsewhere").mkdir()
            (out / "reports" / "latest.md").symlink_to(out / "elsewhere" / "kept.md")
            (out / "reports" / "latest.json").symlink_to(out / "elsewhere" / "kept.json")
            (out / "reports" / ".saw-write-check").symlink_to(out / "elsewhere" / "check")
        followed = self.both(str(self.infected), "-d", "reports", prepare=links)
        self.assertEqual(followed["files"]["reports/latest.md"][0], "link")
        self.assertNotEqual(followed["files"]["reports/latest.json"][0], "link")

        def untrusted(out):
            (out / "reports").mkdir()
            (out / "reports").chmod(0o777)
            (out / "reports" / "latest.md").symlink_to(out / "elsewhere.md")
        refused = self.both(str(self.infected), "-d", "reports", prepare=untrusted)
        self.assertEqual(refused["status"], 4)
        self.assertIn("RedirectedPath: reports/latest.md is a link", refused["stderr"])

    def test_a_named_folder_saw_cannot_use_is_replaced_by_a_kept_one(self):
        def untrusted(out):
            (out / "real").mkdir()
            (out / "open").mkdir()
            (out / "open" / "link").symlink_to(out / "real")
            (out / "open").chmod(0o777)
        redirected = self.both(str(self.infected), "-d", "open/link", "--sarif", "open/link/scan.sarif", prepare=untrusted)
        self.assertIn("is reached through a link saw does not follow", redirected["stderr"])

        def closed(out):
            (out / "shut").mkdir()
            (out / "shut").chmod(0o500)
        unwritable = self.both(str(self.infected), "-d", "shut/reports", prepare=closed)
        self.assertIn("cannot be written (Permission denied)", unwritable["stderr"])
        self.both(str(self.infected), "-d", "shut", prepare=closed)
        self.both(str(self.infected), "-d", "a-file", prepare=lambda out: (out / "a-file").write_text("x\n"))

    def test_findings_in_a_repository_are_dated_only_in_the_json_document(self):
        repository = self.new_repo("work")
        samples.write_infected_project(repository / "app")
        self.commit(repository, "files")
        self.both(str(repository), "-d", "reports")
        self.both(str(repository), "--json", "-d", "reports")


if __name__ == "__main__":
    unittest.main()
