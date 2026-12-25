#!/usr/bin/env python3
"""Guards for the scanner-pin tooling in .github/scripts/pin_tools.py.

The tooling stops the worm-guard gate's pinned scanner (`sentinel-ref`) from silently drifting
behind the detection engine. A bug in it fails OPEN (drift sails through) or CLOSED (blocks
unrelated PRs), so the fiddly boundaries are pinned here, not only in CI. The module is imported by
path (it lives outside the package) and its pure decision functions are exercised directly:
  - TestExtractPin  — the pin extraction (40-hex only; a floating `main` yields None).
  - TestEngine      — which paths are the detection engine, and that it holds all the build reads.
  - TestFreshness   — the in-band PR gate (engine changed ⇒ pin bumped, or deferred).
  - TestSynced      — the in-band sync gate: every pin carrier holds the SAME SHA.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / ".github" / "scripts" / "pin_tools.py"

_spec = importlib.util.spec_from_file_location("pin_tools", SCRIPT)
pt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pt)

SHA_A = "050f3b6e4557629493177b5eea39867e31ed4173"
SHA_B = "5e28e6548d2275ee7cec3a0e141a9b53f6544bcb"


class TestExtractPin(unittest.TestCase):
    def test_extracts_40hex_sha(self):
        self.assertEqual(pt.extract_pin(f"          sentinel-ref: {SHA_A}   # merge of #1170"), SHA_A)

    def test_floating_ref_yields_none(self):
        self.assertIsNone(pt.extract_pin("          sentinel-ref: main"))

    def test_no_pin_yields_none(self):
        self.assertIsNone(pt.extract_pin("nothing to see here"))

    def test_pin_files_lists_both_carriers(self):
        # PIN_FILES is the single source for "which files pin the scanner" — both the worm-guard gate
        # and the release self-scan must be in it, or `synced` can't gate one.
        self.assertIn(".github/workflows/saw-guard.yml", pt.PIN_FILES)
        self.assertIn(".github/workflows/release.yml", pt.PIN_FILES)


# An ADDED (+) pin bump hunk vs. the pin present only as unchanged CONTEXT vs. a reset to floating.
GUARD_HEADER = (
    "diff --git a/.github/workflows/saw-guard.yml b/.github/workflows/saw-guard.yml\n"
    "--- a/.github/workflows/saw-guard.yml\n"
    "+++ b/.github/workflows/saw-guard.yml\n"
    "@@ -1,2 +1,2 @@\n"
)
PIN_BUMP_DIFF = GUARD_HEADER + (
    " jobs:\n"
    f"-          sentinel-ref: {SHA_B}\n"
    f"+          sentinel-ref: {SHA_A}\n"
)
PIN_CONTEXT_DIFF = GUARD_HEADER + f"           sentinel-ref: {SHA_B}\n"        # leading space, not '+'
PIN_FLOATING_DIFF = GUARD_HEADER + f"-          sentinel-ref: {SHA_B}\n+          sentinel-ref: main\n"
PIN_IN_ANOTHER_FILE_DIFF = (
    "diff --git a/docs/how-to/pin.md b/docs/how-to/pin.md\n"
    "--- a/docs/how-to/pin.md\n"
    "+++ b/docs/how-to/pin.md\n"
    "@@ -1,1 +1,3 @@\n"
    "++ b/.github/workflows/saw-guard.yml\n"
    f"+          sentinel-ref: {SHA_A}\n"
)
PIN_MOVED_DIFF = GUARD_HEADER + f"-          sentinel-ref: {SHA_B}\n jobs:\n+          sentinel-ref: {SHA_B}\n"

ENGINE = "crates/saw-detect/src/matchers.rs\n"
GUARD = ".github/workflows/saw-guard.yml\n"


class TestEngine(unittest.TestCase):
    def test_a_file_inside_a_crate_is_the_engine(self):
        for path in ("crates/saw-detect/src/matchers.rs", "crates/saw-data/data/signatures.yml",
                     "crates/saw-cli/Cargo.toml"):
            self.assertTrue(pt.is_engine_path(path), path)

    def test_the_workspace_files_the_build_reads_are_the_engine(self):
        for path in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml"):
            self.assertTrue(pt.is_engine_path(path), path)

    def test_a_crates_tests_and_examples_are_not_the_engine(self):
        for path in ("crates/saw-detect/tests/signatures.rs", "crates/saw-act/examples/fix_verdict_probe.rs",
                     "crates/saw-cli/tests/data/recorded_replies.txt"):
            self.assertFalse(pt.is_engine_path(path), path)

    def test_the_crates_folders_own_files_and_other_folders_are_not_the_engine(self):
        for path in ("crates/README.md", "crates/layers.toml", "crates/dependencies.toml", "README.md",
                     "tests/test_rust_workspace.py", "docs/crates/x.md", "src/crates/x.rs"):
            self.assertFalse(pt.is_engine_path(path), path)

    def test_engine_paths_keeps_only_the_engine_in_order(self):
        self.assertEqual(pt.engine_paths(["README.md", "Cargo.lock", "crates/saw-git/src/a.rs",
                                          "crates/saw-git/tests/a.rs"]),
                         ["Cargo.lock", "crates/saw-git/src/a.rs"])

    def test_everything_the_rust_build_compiles_in_is_the_engine_or_the_agent_guidance(self):
        outside = []
        for source in sorted((REPO / "crates").glob("*/src/**/*.rs")):
            for named in _COMPILED_IN.findall(source.read_text(encoding="utf-8")):
                path = (source.parent / named).resolve().relative_to(REPO).as_posix()
                if not (pt.is_engine_path(path) or path.startswith("agent-guidance/")):
                    outside.append(f"{source.relative_to(REPO)} compiles in {path}")
        self.assertEqual(outside, [])

    def test_a_file_compiled_in_from_outside_the_engine_is_found(self):
        self.assertEqual(_COMPILED_IN.findall('const X: &str = include_str!("../../../src/x.yml");\n'
                                              'const Y: &[u8] = include_bytes!( "y.bin" );'),
                         ["../../../src/x.yml", "y.bin"])


_COMPILED_IN = re.compile(r'\binclude(?:_str|_bytes)?!\s*\(\s*"([^"]+)"')


class TestFreshness(unittest.TestCase):
    def _code(self, changed: str, diff: str, deferred: bool = False) -> int:
        return pt.freshness(changed.splitlines(), diff, deferred)[0]

    def test_engine_changed_without_bump_fails(self):
        self.assertEqual(self._code(ENGINE, ""), 1)

    def test_engine_changed_with_bump_passes(self):
        self.assertEqual(self._code(ENGINE + GUARD, PIN_BUMP_DIFF), 0)

    def test_engine_changed_deferred_passes(self):
        self.assertEqual(self._code(ENGINE, "", deferred=True), 0)

    def test_no_engine_change_passes(self):
        self.assertEqual(self._code("README.md\ndocs/x.md\ncrates/README.md\n", ""), 0)

    def test_tests_and_examples_do_not_trigger(self):
        self.assertEqual(self._code("crates/saw-detect/tests/signatures.rs\n"
                                    "crates/saw-act/examples/fix_verdict_probe.rs\n", ""), 0)

    def test_a_lock_change_alone_triggers(self):
        self.assertEqual(self._code("Cargo.lock\n", ""), 1)

    def test_pin_line_as_context_is_not_a_bump(self):
        self.assertEqual(self._code(ENGINE, PIN_CONTEXT_DIFF), 1)

    def test_floating_ref_is_not_a_valid_bump(self):
        self.assertEqual(self._code(ENGINE, PIN_FLOATING_DIFF), 1)

    def test_a_pin_line_added_to_another_file_is_not_a_bump(self):
        self.assertEqual(self._code(ENGINE + "docs/how-to/pin.md\n", PIN_IN_ANOTHER_FILE_DIFF), 1)

    def test_a_pin_line_moved_within_its_file_is_not_a_bump(self):
        self.assertEqual(self._code(ENGINE + GUARD, PIN_MOVED_DIFF), 1)

    def test_a_bump_beside_a_pin_line_in_another_file_passes(self):
        self.assertEqual(self._code(ENGINE + GUARD, PIN_IN_ANOTHER_FILE_DIFF + PIN_BUMP_DIFF), 0)


class TestSynced(unittest.TestCase):
    def test_matching_pins_pass(self):
        code, _ = pt.pins_synced({"a.yml": SHA_A, "b.yml": SHA_A})
        self.assertEqual(code, 0)

    def test_mismatched_pins_fail(self):
        code, msgs = pt.pins_synced({"a.yml": SHA_A, "b.yml": SHA_B})
        self.assertEqual(code, 1)
        self.assertTrue(any("mismatch" in m for m in msgs))

    def test_floating_or_missing_pin_fails(self):
        self.assertEqual(pt.pins_synced({"a.yml": SHA_A, "b.yml": None})[0], 1)

    def test_single_carrier_is_trivially_synced(self):
        self.assertEqual(pt.pins_synced({"a.yml": SHA_A})[0], 0)


class TestFreshnessCommand(unittest.TestCase):
    """The freshness command, which reads the pull request's changes from its merge commit, with git
    mocked."""

    MERGE, BASE, HEAD = "m" * 40, "b" * 40, "h" * 40

    def _command(self, *, parents=None, names="crates/saw-detect/src/a.rs\0", diff="", deferred="no",
                 failing=()):
        calls = []

        def fake_run(cmd):
            calls.append(cmd)
            failed = next((c for c in failing if cmd[:len(c)] == c), None)
            if failed:
                return CompletedProcess(args=cmd, returncode=128, stdout="", stderr="fatal: bad object")
            if cmd[:2] == ["git", "rev-list"]:
                listed = parents if parents is not None else [self.MERGE, self.BASE, self.HEAD]
                return CompletedProcess(args=cmd, returncode=0, stdout=" ".join(listed) + "\n", stderr="")
            if cmd[:3] == ["git", "diff", "--name-only"]:
                return CompletedProcess(args=cmd, returncode=0, stdout=names, stderr="")
            return CompletedProcess(args=cmd, returncode=0, stdout=diff, stderr="")
        with mock.patch.object(pt, "_run", side_effect=fake_run), \
             mock.patch.dict(pt.os.environ, {"DEFERRED": deferred}):
            code = pt.main(["freshness", "HEAD"])
        return code, calls

    def test_an_engine_change_without_a_bump_fails(self):
        self.assertEqual(self._command()[0], 1)

    def test_an_engine_change_with_a_bump_passes(self):
        self.assertEqual(self._command(diff=PIN_BUMP_DIFF)[0], 0)

    def test_a_deferred_engine_change_passes(self):
        self.assertEqual(self._command(deferred="yes")[0], 0)

    def test_the_changes_are_read_from_the_base_to_the_merge(self):
        _, calls = self._command()
        diffs = [c for c in calls if c[:2] == ["git", "diff"]]
        self.assertEqual([c[-2:] for c in diffs], [[self.BASE, self.MERGE]] * 2)
        self.assertTrue(all("--no-renames" in c for c in diffs))
        self.assertIn("-z", diffs[0])

    def test_a_commit_that_is_not_a_merge_fails_closed(self):
        for parents in ([self.HEAD, self.BASE], [self.HEAD], []):
            self.assertEqual(self._command(parents=parents, deferred="yes")[0], 1, parents)

    def test_a_git_failure_fails_closed(self):
        for failing in (["git", "rev-list"], ["git", "diff", "--name-only"], ["git", "diff", "--no-renames"]):
            self.assertEqual(self._command(failing=[failing], deferred="yes")[0], 1, failing)


class TestDrift(unittest.TestCase):
    """The out-of-band drift backstop's git/gh glue (#1293) — the pure functions are covered above,
    but `drift()` itself was untested, and a silent regression there fails OPEN (drift sails through).
    `_run` and the pin/issue lookups are mocked so no real git/gh runs."""

    @staticmethod
    def _cp(rc=0, out="", err=""):
        return CompletedProcess(args=[], returncode=rc, stdout=out, stderr=err)

    def _drift(self, *, pin=SHA_A, existing=None, diff_rc=0,
               names_out="crates/saw-detect/src/a.rs\0crates/saw-detect/src/b.rs\0"):
        calls = []

        def fake_run(cmd):
            calls.append(cmd)
            if cmd[:3] == ["git", "diff", "--name-only"]:
                return self._cp(rc=diff_rc, out=names_out if diff_rc == 0 else "",
                                err="fatal: bad object" if diff_rc else "")
            if cmd[:2] == ["git", "rev-parse"]:
                return self._cp(out="abc1234\n")
            return self._cp(out="")            # gh issue create/comment/close
        with mock.patch.object(pt, "extract_pin_file", return_value=pin), \
             mock.patch.object(pt, "_find_drift_issue", return_value=existing), \
             mock.patch.object(pt, "_run", side_effect=fake_run):
            rc = pt.drift()
        return rc, calls

    def test_unreadable_pin_fails_closed(self):
        rc, _ = self._drift(pin=None)
        self.assertEqual(rc, 1)

    def test_git_diff_error_fails_closed(self):
        # A git error must return 1 (fail closed), never be mistaken for "no engine file changed"
        # (which would fail OPEN). The backstop silently passing on a git error is the exact hazard.
        rc, calls = self._drift(diff_rc=128)
        self.assertEqual(rc, 1)
        self.assertFalse(any("create" in c for c in calls))    # no issue churn on a hard error

    def test_no_drift_returns_zero(self):
        rc, calls = self._drift(names_out="README.md\0crates/saw-detect/tests/a.rs\0")
        self.assertEqual(rc, 0)
        self.assertFalse(any(c[:3] == ["gh", "issue", "create"] for c in calls))

    def test_no_drift_closes_existing_issue(self):
        rc, calls = self._drift(names_out="", existing="42")
        self.assertEqual(rc, 0)
        self.assertTrue(any(c[:3] == ["gh", "issue", "close"] for c in calls))

    def test_drift_lists_both_names_of_a_rename_unquoted(self):
        _, calls = self._drift()
        diff = next(c for c in calls if c[:3] == ["git", "diff", "--name-only"])
        self.assertIn("--no-renames", diff)
        self.assertIn("-z", diff)

    def test_drift_comments_on_existing_issue(self):
        rc, calls = self._drift(existing="7")
        self.assertEqual(rc, 0)
        self.assertTrue(any(c[:3] == ["gh", "issue", "comment"] for c in calls))

    def test_drift_creates_issue_with_per_line_bullets(self):
        # A changed path CONTAINING A SPACE must be ONE bullet (#1293), and only engine files are listed.
        rc, calls = self._drift(existing=None, names_out="crates/saw-git/src/a file.rs\0README.md\0Cargo.lock\0")
        self.assertEqual(rc, 0)
        create = next(c for c in calls if c[:3] == ["gh", "issue", "create"])
        body = create[create.index("--body") + 1]
        self.assertIn("- crates/saw-git/src/a file.rs", body)  # one bullet, space preserved
        self.assertIn("- Cargo.lock", body)
        self.assertNotIn("README.md", body)


if __name__ == "__main__":
    unittest.main()
