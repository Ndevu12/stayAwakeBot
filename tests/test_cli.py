#!/usr/bin/env python3
"""Tests for the unified `saw` dispatcher (stayawake.cli).

These verify pure ROUTING — that each verb maps to the right service call with the
right arguments — plus the guards the redesign promised:
  * no subcommand/alias name collisions (so a future verb can't silently shadow one),
  * legacy flag spellings (--local-only / --open-pr) still parse,
  * the `saw sec <verb>` namespace seam is a transparent no-op today,
  * pyproject ships saw/stayawake + the health scripts, and NO legacy security scripts.
The real scanning/remediation functions are mocked; we assert how they are called.
"""
from __future__ import annotations

import argparse
import io
import pathlib
import tomllib
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from stayawake import cli, native_saw
from tests.support.real_host import READS_THE_REAL_HOST, probes_that_find_nothing
from stayawake.utils import exitcodes



_state_dir = ""


def setUpModule():
    """These tests compose the real audit, which reads and rewrites saw's own cross-run state file.
    A return is reported once and then cleared, so a suite run would consume the operator's own
    evidence. Point it at a throwaway."""
    global _state_dir, _watcher_folder
    _state_dir = tempfile.mkdtemp(prefix="cli-state-")
    os.environ["SAW_AUTORUN_BASELINE"] = str(pathlib.Path(_state_dir) / "autorun-baseline.json")
    from stayawake.bots.security import watchrecord
    _watcher_folder = mock.patch.object(watchrecord, "shared_folder",
                                        return_value=pathlib.Path(_state_dir) / "watcher")
    _watcher_folder.start()


def tearDownModule():
    os.environ.pop("SAW_AUTORUN_BASELINE", None)
    _watcher_folder.stop()
    shutil.rmtree(_state_dir, ignore_errors=True)


class TestParserIntegrity(unittest.TestCase):
    def _subaction(self):
        parser = cli.build_parser()
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                return action
        raise AssertionError("no subparsers action found")

    def test_no_name_or_alias_collisions(self):
        names = list(self._subaction()._name_parser_map.keys())
        self.assertEqual(len(names), len(set(names)), f"duplicate names: {names}")

    def test_all_canonical_verbs_present(self):
        names = self._subaction()._name_parser_map.keys()
        for verb in cli.VERBS:
            self.assertIn(verb, names)

    def _walk(self, parser=None, path="saw", offered=True):
        """Every parser in the tree, deduplicated (aliases share one parser object).

        Yields `(path, parser, offered)`. A subcommand argparse does not list — one added with no
        help, or with SUPPRESS — is not offered to anyone: it is an entry something saw installed
        calls, not a command a person types."""
        parser = parser or cli.build_parser()
        yield path, parser, offered
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                listed = {c.metavar or c.dest for c in action._choices_actions
                          if c.help is not argparse.SUPPRESS}
                seen = set()
                for name, child in action._name_parser_map.items():
                    if id(child) not in seen:
                        seen.add(id(child))
                        yield from self._walk(child, f"{path} {name}", name in listed)

    def test_every_command_help_states_purpose_and_shows_examples(self):
        # clig.dev: `-h` must say what the command is FOR and show how it is invoked. Asked of what
        # a person is OFFERED: a subcommand argparse never lists is an entry something saw installed
        # calls. Naming those individually is how the next one gets forgotten.
        for path, parser, offered in self._walk():
            if not offered:
                continue
            with self.subTest(command=path):
                self.assertTrue(parser.description, f"{path}: no description")
                self.assertTrue(parser.epilog, f"{path}: no examples")
                self.assertIn("examples:", parser.epilog)

    def test_example_lines_fit_an_80_column_terminal(self):
        # The examples are printed verbatim (they carry aligned comments), so nothing else
        # protects them from wrapping into an unreadable mess on a default-width terminal.
        for path, parser, _offered in self._walk():
            for line in (parser.epilog or "").splitlines():
                with self.subTest(command=path, line=line):
                    self.assertLessEqual(len(line), 79)


class TestScanRouting(unittest.TestCase):
    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_flags_map_to_service_signature(self, m):
        # Local scan: positionals are PATHS; output flags route through.
        rc = cli.main(["scan", "-c", "cfg.yml", "./repo", "-p", "extra",
                       "--json", "--sarif", "out.sarif", "-d", "rep", "--alert"])
        self.assertEqual(rc, 0)
        # config_path is the one positional; everything else is keyword-only now.
        (config_path,) = m.call_args.args
        kw = m.call_args.kwargs
        self.assertEqual(config_path, "cfg.yml")
        self.assertFalse(kw["remote"])
        self.assertTrue(kw["json_out"])
        self.assertEqual(kw["sarif_path"], "out.sarif")
        self.assertEqual(kw["reports_dir"], "rep")
        self.assertTrue(kw["alert"])
        self.assertIn("./repo", kw["paths"])
        self.assertIn("extra", kw["paths"])
        self.assertIsNone(kw["slugs"])

    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_remote_positionals_are_slugs_with_selectors(self, m):
        # Under --remote, positionals route to `slugs`; --user/--org route to selectors.
        cli.main(["scan", "--remote", "owner/repo", "--user", "alice", "--org", "acme"])
        kw = m.call_args.kwargs
        self.assertTrue(kw["remote"])
        self.assertIn("owner/repo", kw["slugs"])
        self.assertEqual(kw["users"], ["alice"])
        self.assertEqual(kw["orgs"], ["acme"])
        self.assertIsNone(kw["paths"])

    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_user_or_org_implies_remote(self, m):
        cli.main(["scan", "--user", "alice"])
        self.assertTrue(m.call_args.kwargs["remote"])      # naming an account ⇒ remote
        cli.main(["scan", "--org", "acme"])
        self.assertTrue(m.call_args.kwargs["remote"])

    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_scan_defaults_to_local(self, m):
        cli.main(["scan"])
        self.assertFalse(m.call_args.kwargs["remote"])

    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_bare_scan_passes_no_paths(self, m):
        cli.main(["scan"])
        self.assertIsNone(m.call_args.kwargs["paths"])

    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_short_alias_routes_to_scan(self, m):
        cli.main(["s", "-r"])
        self.assertTrue(m.call_args.kwargs["remote"])

    def test_scan_is_read_only_no_remediation_or_legacy_flags(self):
        # The redesign removed --fix/--apply/--pr (remediation → `saw fix`) and the
        # --local/--fail flags (local is the default; the verdict IS the exit code).
        for flag in ("--fix", "--apply", "--pr", "--local", "--local-only", "-f"):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                cli.main(["scan", flag])


class TestACommandThatCannotCompleteFailsClosed(unittest.TestCase):
    """An unexpected error ends the command as a run that could not complete, never as a verdict."""

    def _run(self, boom):
        err, out = io.StringIO(), io.StringIO()
        with mock.patch.object(cli.dispatch, "build_parser", self._parser_raising(boom)), \
             redirect_stderr(err), redirect_stdout(out):
            code = cli.dispatch.main(["scan"])
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _parser_raising(boom):
        def build():
            p = argparse.ArgumentParser()
            sub = p.add_subparsers(dest="command")
            s = sub.add_parser("scan")
            s.set_defaults(func=lambda _a: (_ for _ in ()).throw(boom))
            return p
        return build

    def test_it_never_exits_zero(self):
        code, _out, _err = self._run(OSError("the kernel refused the process table"))
        self.assertNotEqual(code, 0, "a crashed run must never read as clean")
        self.assertEqual(code, exitcodes.DID_NOT_RUN)

    def test_it_is_distinguishable_from_a_run_that_answered_in_part(self):
        code, _out, _err = self._run(RuntimeError("boom"))
        self.assertNotEqual(code, exitcodes.INCOMPLETE,
                            "a command that printed nothing must not read like one that "
                            "printed a partial report")

    def test_it_says_so_on_stderr_not_in_the_report(self):
        _code, out, err = self._run(RuntimeError("engine exploded"))
        self.assertIn("did not complete", err)
        self.assertIn("RuntimeError", err)
        self.assertEqual(out, "", "a failure must not pollute the report on stdout")

    def test_a_repository_cannot_control_the_terminal_through_it(self):
        _code, _out, err = self._run(OSError("\x1b[2K\r##[error]saw: 0 infected"))
        self.assertNotIn("\x1b", err)
        self.assertNotIn("##[", err)

    def test_an_interrupt_is_not_swallowed(self):
        with mock.patch.object(cli.dispatch, "build_parser",
                               self._parser_raising(KeyboardInterrupt())), \
             redirect_stderr(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                cli.dispatch.main(["scan"])

    def test_an_ordinary_verdict_still_passes_through(self):
        def build():
            p = argparse.ArgumentParser()
            sub = p.add_subparsers(dest="command")
            s = sub.add_parser("scan")
            s.set_defaults(func=lambda _a: 1)
            return p
        with mock.patch.object(cli.dispatch, "build_parser", build):
            self.assertEqual(cli.dispatch.main(["scan"]), 1)


class TestSecNamespace(unittest.TestCase):
    @mock.patch("stayawake.bots.security.service.scan", return_value=0)
    def test_leading_sec_token_is_stripped(self, m):
        cli.main(["sec", "scan", "-r"])
        self.assertTrue(m.call_args.kwargs["remote"])


class TestFix(unittest.TestCase):
    @mock.patch("stayawake.bots.security.remediator.fix", return_value=0)
    def test_fix_routes_to_remediator_fix(self, m):
        rc = cli.main(["fix"])
        self.assertEqual(rc, 0)
        (config_path,) = m.call_args.args
        kw = m.call_args.kwargs
        self.assertIsNone(config_path)
        self.assertFalse(kw["remote"])      # local by default
        self.assertIsNone(kw["paths"])
        self.assertFalse(kw["no_stream"])

    @mock.patch("stayawake.bots.security.remediator.fix", return_value=0)
    def test_remote_scope(self, m):
        cli.main(["fix", "--remote"])
        self.assertTrue(m.call_args.kwargs["remote"])

    @mock.patch("stayawake.bots.security.remediator.fix", return_value=0)
    def test_paths_route_through(self, m):
        cli.main(["fix", "./repo", "-p", "extra"])
        paths = m.call_args.kwargs["paths"]
        self.assertIn("./repo", paths)
        self.assertIn("extra", paths)

    @mock.patch("stayawake.bots.security.remediator.fix", return_value=0)
    def test_pr_flag_routes_publish(self, m):
        cli.main(["fix"])
        self.assertFalse(m.call_args.kwargs["pr"])      # default = prepare a branch, no PR
        cli.main(["fix", "--pr"])
        self.assertTrue(m.call_args.kwargs["pr"])       # --pr = publish
        cli.main(["fix", "--open-pr"])                  # accepted alias
        self.assertTrue(m.call_args.kwargs["pr"])

    def test_fix_rejects_apply(self):
        # --apply is gone: cleanup is a branch (default) or a PR (--pr), never an in-place apply.
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            cli.main(["fix", "--apply"])

    @mock.patch("stayawake.bots.security.remediator.fix", return_value=2)
    def test_missing_explicit_config_exits_nonzero(self, _):
        # #1054: a missing --config is a clean exit-2, not a crash; fix propagates it.
        self.assertEqual(cli.main(["fix", "--config", "nope.yml"]), 2)

    @mock.patch("stayawake.bots.security.remediator.fix", return_value=1)
    def test_needs_review_propagates_exit_one(self, _):
        # A repo that couldn't be auto-cleaned makes fix exit 1 (a CI signal).
        self.assertEqual(cli.main(["fix"]), 1)


class TestHook(unittest.TestCase):
    @mock.patch("stayawake.bots.security.hook.run_event", return_value=0)
    def test_run_passes_no_stream(self, m):
        cli.main(["hook", "run", "--no-stream", "post-checkout"])
        self.assertTrue(m.call_args.kwargs["no_stream"])
        cli.main(["hook", "run", "post-checkout"])
        self.assertFalse(m.call_args.kwargs["no_stream"])

    @mock.patch("stayawake.bots.security.hook.status", return_value=0)
    def test_status_routes(self, m):
        self.assertEqual(cli.main(["hook", "status"]), 0)
        self.assertTrue(m.called)
        cli.main(["hook", "status", "--no-stream"])
        self.assertTrue(m.call_args.kwargs["no_stream"])
        self.assertTrue(m.call_args.kwargs["standing_in"])

    @mock.patch("stayawake.bots.security.hook.repair", return_value=0)
    def test_repair_counts_the_repository_it_runs_in(self, m):
        self.assertEqual(cli.main(["hook", "repair", "--no-stream"]), 0)
        self.assertTrue(m.call_args.kwargs["standing_in"])

    @mock.patch("stayawake.bots.security.hook.install", return_value=0)
    def test_install_passes_no_stream(self, m):
        cli.main(["hook", "install", "--no-stream"])
        self.assertTrue(m.call_args.kwargs["no_stream"])


class TestNoStreamIsStandard(unittest.TestCase):
    """Derived from the parser tree, never from a list: a command nobody remembered to name is
    exactly the one a hand-written inventory cannot catch."""

    @staticmethod
    def _commands():
        """Every (path, parser) in the tree, walked once per parser so aliases are not re-reported."""
        from stayawake.cli.dispatch import build_parser
        found, seen = [], set()

        def walk(parser, path):
            found.append((path, parser))
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for name, child in action.choices.items():
                        if id(child) not in seen:
                            seen.add(id(child))
                            walk(child, f"{path} {name}")

        walk(build_parser(), "saw")
        return found

    def test_every_command_declares_whether_it_streams(self):
        undeclared = [path for path, p in self._commands()
                      if p.get_default("func") is not None and not hasattr(p, "saw_streams")]
        self.assertEqual(undeclared, [], "a runnable command must say whether it renders live "
                                         "output — build it with add_command, or call "
                                         "declare_streaming on it")

    def test_a_command_that_streams_takes_no_stream(self):
        missing = [path for path, p in self._commands()
                   if getattr(p, "saw_streams", False)
                   and not any(a.dest == "no_stream" for a in p._actions)]
        self.assertEqual(missing, [])

    def test_a_command_that_streams_can_be_asked_to(self):
        missing = [path for path, p in self._commands()
                   if getattr(p, "saw_streams", False)
                   and not any("--stream" in a.option_strings for a in p._actions)]
        self.assertEqual(missing, [])

    def test_a_command_that_does_not_stream_has_no_flag_to_offer(self):
        spurious = [path for path, p in self._commands()
                    if hasattr(p, "saw_streams") and not p.saw_streams
                    and any(a.dest in ("no_stream", "force_stream") for a in p._actions)]
        self.assertEqual(spurious, [])

    def test_the_flag_survives_being_given_before_a_subcommand(self):
        """A subcommand carrying the same flag must not reset what its parent already set."""
        from stayawake.cli.argtypes import no_stream_requested
        from stayawake.cli.dispatch import build_parser
        p = build_parser()
        for argv in (["watch", "--no-stream", "status"], ["watch", "status", "--no-stream"],
                     ["watch", "--no-stream"], ["auth", "--no-stream", "status"]):
            self.assertTrue(no_stream_requested(p.parse_args(argv)), argv)
        self.assertFalse(no_stream_requested(p.parse_args(["watch", "status"])))
        from stayawake.cli.argtypes import stream_requested
        for argv in (["watch", "--stream", "status"], ["watch", "status", "--stream"],
                     ["audit", "--stream"]):
            self.assertTrue(stream_requested(p.parse_args(argv)), argv)
        self.assertFalse(stream_requested(p.parse_args(["watch", "status"])))


class TestDiscard(unittest.TestCase):
    @mock.patch("stayawake.bots.security.remediator.discard", return_value=0)
    def test_branch_pr_remote_route(self, m):
        cli.main(["discard", "--branch"])
        self.assertTrue(m.call_args.kwargs["branch"])
        self.assertFalse(m.call_args.kwargs["pr"])
        cli.main(["discard", "--pr", "--remote"])
        self.assertTrue(m.call_args.kwargs["pr"] and m.call_args.kwargs["remote"])
        cli.main(["discard", "-br"])                    # short alias for --branch
        self.assertTrue(m.call_args.kwargs["branch"])

    @mock.patch("stayawake.bots.security.remediator.discard", return_value=2)
    def test_bare_discard_propagates_exit(self, _):
        # No flag → remediator.discard returns 2 (usage error); the CLI propagates it.
        self.assertEqual(cli.main(["discard"]), 2)


class TestAudit(unittest.TestCase):
    def _audit(self, argv, findings=None):
        with mock.patch("stayawake.bots.security.hygiene.render", return_value=""), \
             mock.patch("stayawake.bots.security.hygiene.audit_checks",
                        return_value=probes_that_find_nothing(findings)), \
             mock.patch("stayawake.lib.auth.resolve_token", return_value=(None, None)), \
             redirect_stdout(io.StringIO()):
            return cli.main(argv)

    def test_clean_audit_returns_zero(self):
        self.assertEqual(self._audit(["audit"]), 0, READS_THE_REAL_HOST)

    def test_fail_flag_gates_on_warning(self):
        warning = mock.Mock()
        warning.severity = "warning"
        self.assertEqual(self._audit(["audit", "-f"], {"cached credentials": [warning]}), 1,
                         READS_THE_REAL_HOST)

    @mock.patch("stayawake.bots.security.hygiene.render", return_value="")
    @mock.patch("stayawake.bots.security.hygiene.audit_checks", return_value=[])
    @mock.patch("stayawake.lib.auth.resolve_token", return_value=(None, None))
    def test_cli_delegates_to_hygiene_audit_checks(self, _tok, m_checks, _render):
        # Regression: `saw audit` must get its checks from hygiene.audit_checks() (the single
        # composition site) — NOT hand-assemble a subset, which is how the runner-persistence probe
        # was once silently dropped from the CLI. Locks the delegation + that branch is forwarded.
        with redirect_stdout(io.StringIO()):
            cli.main(["audit", "--repo", "o/r", "-b", "dev"])
        m_checks.assert_called_once()
        self.assertEqual(m_checks.call_args.args[2], "dev")   # branch forwarded through


class TestHarden(unittest.TestCase):
    @mock.patch("stayawake.bots.security.harden.run", return_value=(0, "in place\n"))
    def test_prints_the_report_and_propagates_exit(self, m):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["harden"]), 0)
        m.assert_called_once_with()
        self.assertIn("in place", buf.getvalue())

    @mock.patch("stayawake.bots.security.harden.run", return_value=(2, "This command must run as root."))
    def test_not_root_is_nonzero(self, _):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["harden"]), 2)


class TestDispatcherOwnedCommands(unittest.TestCase):
    @mock.patch("stayawake.lib.auth.resolve_token", return_value=(None, None))
    def test_doctor_runs(self, _):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["doctor"]), 0)
        self.assertIn("saw resolves to", buf.getvalue())

    def test_search_finds_remediation(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["search", "open", "a", "pr"]), 0)
        self.assertIn("saw fix", buf.getvalue())

    def test_search_finds_installed_tree_on_fix(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["search", "installed", "tree"]), 0)
        self.assertIn("saw fix", buf.getvalue())
        self.assertNotIn("saw condemn", buf.getvalue())

    def test_search_finds_harden(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["search", "host", "deny"]), 0)
        self.assertIn("saw harden", buf.getvalue())

    def test_search_finds_audit(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["search", "hygiene"]), 0)
        self.assertIn("saw audit", buf.getvalue())

    def test_search_no_match_returns_zero(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["search", "zzzznotacommand"]), 0)

    def test_completion_bash(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["completion", "bash"]), 0)
        self.assertIn("complete -F", buf.getvalue())


class TestTopLevel(unittest.TestCase):
    def test_no_command_prints_welcome(self):
        # Bare `saw` now shows the branded welcome (#1177), not the argparse dump. Captured
        # stdout is not a TTY → plain text with NO ANSI, so scripted callers stay clean.
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main([]), 0)
        out = buf.getvalue()
        self.assertIn("Get started", out)
        self.assertIn("saw scan", out)
        self.assertNotIn("\033", out)              # no colour when captured
        # The full command list still lives at `saw -h`, which argparse owns.

    def test_intro_prints_tour(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["intro"]), 0)
        self.assertIn("Four verbs", buf.getvalue())
        self.assertIn("saw harden", buf.getvalue())

    def test_welcome_alias_routes_to_intro(self):
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["welcome"]), 0)
        self.assertIn("What it is", buf.getvalue())

    def test_version_exits_zero(self):
        with self.assertRaises(SystemExit) as cm, redirect_stdout(io.StringIO()):
            cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)


class TestPyprojectScripts(unittest.TestCase):
    def test_entry_points(self):
        data = tomllib.loads(pathlib.Path("pyproject.toml").read_text(encoding="utf-8"))
        scripts = data["project"]["scripts"]
        # The renewed sentinel is ONE command: check → refresh the single status issue (#1149).
        # The separate -report / -alert scripts were removed with file-based reporting.
        self.assertIn("stayawake-health-check", scripts, "health checker script must stay registered")
        for gone in ("stayawake-health-report", "stayawake-health-alert"):
            self.assertNotIn(gone, scripts, f"{gone} was removed with file-based reporting")
        # `saw` is the Rust program in the wheel's scripts. `stayawake` runs it.
        self.assertNotIn("saw", scripts)
        self.assertEqual(scripts.get("stayawake"), "stayawake.native_saw:main")
        # The legacy security scripts are REMOVED — `saw` is the only security entry point.
        for legacy in ("stayawake-security-scan", "stayawake-security-report",
                       "stayawake-security-alert", "stayawake-security-remediate",
                       "stayawake-security-audit"):
            self.assertNotIn(legacy, scripts, f"legacy security script {legacy} must be gone")


class TestStayawakeRunsTheSawBesideIt(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bin = pathlib.Path(scratch.name, "bin")
        self.bin.mkdir()
        self.command = self.bin / "stayawake"
        self.command.write_text("")

    def test_the_saw_in_the_commands_folder_is_found(self):
        (self.bin / "saw").write_text("")
        self.assertEqual(native_saw.saw_beside(str(self.command), "darwin"), os.path.join(os.path.realpath(self.bin), "saw"))

    def test_windows_finds_saw_exe(self):
        (self.bin / "saw.exe").write_text("")
        self.assertEqual(native_saw.saw_beside(str(self.command), "win32"), os.path.join(os.path.realpath(self.bin), "saw.exe"))

    @unittest.skipIf(os.name == "nt", "links need privileges on Windows")
    def test_a_linked_command_finds_the_saw_beside_its_real_file(self):
        (self.bin / "saw").write_text("")
        linked = self.bin.parent / "links"
        linked.mkdir()
        (linked / "stayawake").symlink_to(self.command)
        self.assertEqual(native_saw.saw_beside(str(linked / "stayawake"), "darwin"), os.path.join(os.path.realpath(self.bin), "saw"))

    def test_a_folder_without_saw_finds_none(self):
        self.assertIsNone(native_saw.saw_beside(str(self.command), "linux"))

    def test_missing_saw_exits_with_a_message(self):
        with mock.patch("sys.argv", [str(self.command), "--version"]), self.assertRaises(SystemExit) as stopped:
            native_saw.main()
        self.assertEqual(stopped.exception.code, native_saw.MISSING)


if __name__ == "__main__":
    unittest.main()
