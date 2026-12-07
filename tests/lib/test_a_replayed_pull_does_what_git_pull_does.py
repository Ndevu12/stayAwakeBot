#!/usr/bin/env python3
"""A replayed `git pull` and git's own pull, run on twin copies of a folder, leave the same branch,
HEAD commit with its tree, parents and message, refs, index with its conflicts, file bytes,
FETCH_HEAD and operation in progress, and stop at the same place. A pull with an option a replay
cannot honour is asked about."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from unittest import mock

from stayawake.lib.git import git_version, pull_options, replay, typed_command
from tests.support.gitrepo import GitSandbox
from tests.support.local_remotes import allow_local_remotes

_STATE_FILES = ("MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "AUTO_MERGE", "SQUASH_MSG", "ORIG_HEAD", "REBASE_HEAD",
                "CHERRY_PICK_HEAD", "FETCH_HEAD")
_STATE_FOLDERS = ("rebase-merge", "rebase-apply")


class _TwinPulls(GitSandbox):
    """A checkout cloned from a local upstream, pulled twice: by git itself in a copy of the
    checkout, and by saw's replay in its holding copy."""

    def setUp(self):
        super().setUp()
        allow_local_remotes(self)
        plain_messages = mock.patch.dict(os.environ, {"LC_ALL": "C", "LANG": "C"})
        plain_messages.start()
        self.addCleanup(plain_messages.stop)
        self.upstream = self.new_repo("upstream")
        self.write(self.upstream, "kept.txt", "one\ntwo\nthree\n")
        self.commit(self.upstream, "start")
        self.open = self.owned(self.root / "open")
        subprocess.run(["git", "clone", "-q", str(self.upstream), str(self.open)], check=True, capture_output=True,
                       stdin=subprocess.DEVNULL)
        self._identify(self.open)
        self.into = self.root / "holding"

    def _identify(self, repo: Path) -> None:
        for key, value in (("user.name", "Operator"), ("user.email", "operator@example.invalid"),
                           ("commit.gpgsign", "false"), ("gc.auto", "0"), ("maintenance.auto", "false")):
            self.git(repo, "config", key, value)

    def upstream_moves(self, name: str = "new.txt", text: str = "new\n") -> None:
        self.write(self.upstream, name, text)
        self.commit(self.upstream, f"upstream writes {name}")

    def open_moves(self, name: str = "local.txt", text: str = "local\n") -> None:
        self.write(self.open, name, text)
        self.commit(self.open, f"local writes {name}")

    def both_edit_kept(self) -> None:
        self.upstream_moves("kept.txt", "one\nTWO upstream\nthree\n")
        self.open_moves("kept.txt", "one\ntwo local\nthree\n")

    def _replayed(self, *args: str, settings: tuple[str, ...] = ()):
        command = typed_command.read([*(word for setting in settings for word in ("-c", setting)), "pull", *args])
        location = replay.locate(self.open, command)
        if isinstance(location, str):
            return location
        holding = replay.reproduce(location, self.into, command, with_files=True)
        if isinstance(holding, str):
            return holding
        return replay.replay(holding, command, ())

    def _known(self) -> set[str]:
        return {oid for repo in (self.open, self.upstream)
                for oid in self.git(repo, "rev-list", "--all").split()}

    def assert_pulls_as_git_does(self, *args: str, settings: tuple[str, ...] = ()):
        """Pull with `args`, and `-c` with each of `settings`, in a copy of the checkout with git, and
        in the holding copy with saw's replay, and assert both end alike."""
        known = self._known()
        twin = self.root / "twin"
        shutil.rmtree(twin, ignore_errors=True)
        shutil.copytree(self.open, twin, symlinks=True)
        done = self.git_may_fail(twin, *(word for setting in settings for word in ("-c", setting)), "pull", *args)
        result = self._replayed(*args, settings=settings)
        self.assertIsInstance(result, replay.Replayed, f"pull {args}: {result}")
        holding = result.holding
        self.assertEqual(result.finished, done.returncode == 0,
                         f"pull {args}: git said {done.stdout + done.stderr!r}, the replay {result.output!r}")
        if done.returncode != 0:
            said = (done.stderr or done.stdout).strip().splitlines()
            self.assertIn(said[-1], "".join(result.output), f"pull {args}")
        expected = self._end(twin, twin / ".git", known)
        found = self._end(holding.work, holding.bare, known)
        for part in expected:
            with self.subTest(args=args, part=part):
                self.assertEqual(found[part], expected[part])
        return done, result

    def assert_asked(self, *args: str, settings: tuple[str, ...] = ()) -> None:
        command = typed_command.read([*(word for setting in settings for word in ("-c", setting)), "pull", *args])
        why = replay.refusal(command)
        if not why:
            why = self._replayed(*args, settings=settings)
        self.assertIsInstance(why, str, f"pull {args} was replayed")
        self.assertTrue(why, f"pull {args} was replayed")

    def _end(self, work: Path, git_dir: Path, known: set[str]) -> dict:
        """Read how a pull left a repository. Takes its work tree, git directory and the commits that
        existed before. Returns each part by name."""
        def describe(oid: str):
            return self._described(work, oid.strip(), known)
        refs = {}
        for line in self.git(work, "for-each-ref", "--format=%(refname) %(objectname)").splitlines():
            name, _, oid = line.partition(" ")
            refs[name] = describe(oid)
        state = {}
        for name in _STATE_FILES:
            path = git_dir / name
            data = path.read_bytes() if path.exists() else None
            state[name] = describe(data.decode()) if name in ("ORIG_HEAD",) and data else data
        for folder in _STATE_FOLDERS:
            for path in sorted((git_dir / folder).rglob("*")) if (git_dir / folder).is_dir() else ():
                if path.is_file():
                    state[f"{folder}/{path.relative_to(git_dir / folder)}"] = path.read_bytes()
        files = {}
        for path in sorted(work.rglob("*")):
            rel = path.relative_to(work)
            if rel.parts[0] == ".git" or path.is_dir():
                continue
            files[str(rel)] = (os.readlink(path) if path.is_symlink() else path.read_bytes(),
                               os.access(path, os.X_OK))
        head = self.git_may_fail(work, "rev-parse", "-q", "--verify", "HEAD").stdout.strip()
        return {"branch": self.git_may_fail(work, "symbolic-ref", "-q", "HEAD").stdout.strip(),
                "head": describe(head), "refs": refs,
                "index": self.git(work, "ls-files", "-s"), "files": files, "state": state}

    def _described(self, repo: Path, oid: str, known: set[str]):
        """Describe a commit made by the pull by what it holds, any other object by its id. Takes the
        repository, the id and the commits that existed before. Returns the description."""
        if not oid or oid in known or self.git(repo, "cat-file", "-t", oid).strip() != "commit":
            return oid
        raw = self.raw_commit(repo, oid)
        headers, _, message = raw.partition(b"\n\n")
        tree, parents, people = "", [], []
        for line in headers.decode().splitlines():
            field, _, value = line.partition(" ")
            if field == "tree":
                tree = value
            elif field == "parent":
                parents.append(self._described(repo, value, known))
            elif field in ("author", "committer"):
                people.append(value.rsplit(" ", 2)[0])
        return {"tree": tree, "parents": parents, "people": people, "message": message}


class APullThatGitFinishes(_TwinPulls):

    def test_a_pull_that_fast_forwards(self):
        self.upstream_moves()
        self.assert_pulls_as_git_does()

    def test_a_pull_with_nothing_new_when_the_branch_is_ahead(self):
        self.open_moves()
        self.assert_pulls_as_git_does()

    def test_a_diverged_pull_that_merges(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase")

    def test_a_diverged_pull_that_rebases(self):
        self.upstream_moves()
        self.open_moves()
        self.open_moves("second.txt", "second\n")
        self.assert_pulls_as_git_does("--rebase")

    def test_a_pull_that_merges_without_committing(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "--no-commit")

    def test_a_pull_that_squashes(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "--squash")

    def test_a_pull_that_never_fast_forwards(self):
        self.upstream_moves()
        self.assert_pulls_as_git_does("--no-ff")

    def test_a_pull_with_the_ours_strategy(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "-s", "ours")

    def test_a_conflicting_pull_that_takes_their_side(self):
        self.both_edit_kept()
        self.assert_pulls_as_git_does("--no-rebase", "-X", "theirs")

    def test_a_pull_that_signs_off(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "--signoff", "--log")

    def test_a_pull_that_names_the_remote_and_branch(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "origin", "main")

    def test_a_pull_that_names_two_branches_merges_both(self):
        self.git(self.upstream, "branch", "side")
        self.upstream_moves()
        self.git(self.upstream, "checkout", "-q", "side")
        self.upstream_moves("side.txt", "side\n")
        self.git(self.upstream, "checkout", "-q", "main")
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", "origin", "main", "side")

    def test_a_pull_that_follows_pull_rebase(self):
        self.upstream_moves()
        self.open_moves()
        self.git(self.open, "config", "pull.rebase", "true")
        self.assert_pulls_as_git_does()

    def test_a_pull_that_follows_pull_rebase_from_the_global_settings(self):
        self.upstream_moves()
        self.open_moves()
        settings = self.root / "global.gitconfig"
        settings.write_text("[pull]\n\trebase = true\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
            self.assert_pulls_as_git_does()

    def test_a_pull_that_follows_pull_rebase_written_with_no_value(self):
        self.upstream_moves()
        self.open_moves()
        with (self.open / ".git" / "config").open("a", encoding="utf-8") as config:
            config.write("[pull]\n\trebase\n")
        self.assert_pulls_as_git_does()

    def test_a_pull_that_follows_pull_ff_written_with_no_value(self):
        self.upstream_moves()
        with (self.open / ".git" / "config").open("a", encoding="utf-8") as config:
            config.write("[pull]\n\tff\n")
        self.assert_pulls_as_git_does()

    def test_a_pull_that_follows_pull_rebase_written_with_no_value_in_the_global_settings(self):
        self.upstream_moves()
        self.open_moves()
        settings = self.root / "global.gitconfig"
        settings.write_text("[pull]\n\trebase\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
            self.assert_pulls_as_git_does()

    def test_a_pull_whose_strategy_setting_names_a_built_in_strategy(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--no-rebase", settings=("pull.twohead=ours",))

    def test_a_pull_that_follows_merge_ff_from_the_settings(self):
        self.upstream_moves()
        self.git(self.open, "config", "merge.ff", "false")
        self.assert_pulls_as_git_does()

    def test_a_conflicting_pull_that_follows_merge_conflictstyle_from_the_settings(self):
        self.both_edit_kept()
        self.git(self.open, "config", "merge.conflictStyle", "diff3")
        self.assert_pulls_as_git_does("--no-rebase")

    def test_a_pull_that_stashes_by_its_pull_autostash_setting(self):
        self.upstream_moves()
        self.open_moves()
        self.write(self.open, "local.txt", "local, changed\n")
        self.git(self.open, "config", "pull.autostash", "true")
        self.assert_pulls_as_git_does("--rebase")

    def test_a_pull_given_its_setting_on_the_command_line(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does(settings=("pull.rebase=true",))

    def test_a_pull_that_fast_forwards_under_pull_ff_only(self):
        self.upstream_moves()
        self.git(self.open, "config", "pull.ff", "only")
        self.assert_pulls_as_git_does()

    def test_a_rebasing_pull_under_pull_ff_only_rebases(self):
        self.upstream_moves()
        self.open_moves()
        self.git(self.open, "config", "pull.ff", "only")
        self.assert_pulls_as_git_does("--rebase")

    def test_a_dry_run_only_fetches_without_writing(self):
        self.upstream_moves()
        self.assert_pulls_as_git_does("--dry-run")

    def test_a_pull_that_stashes_uncommitted_work_around_a_rebase(self):
        self.upstream_moves()
        self.open_moves()
        self.write(self.open, "local.txt", "local, changed\n")
        self.assert_pulls_as_git_does("--rebase", "--autostash")

    def test_a_pull_into_an_unborn_branch(self):
        self.upstream_moves()
        shutil.rmtree(self.open)
        self.open = self.new_repo("open")
        self._identify(self.open)
        self.git(self.open, "remote", "add", "origin", str(self.upstream))
        self.write(self.open, "untracked.txt", "kept aside\n")
        self.assert_pulls_as_git_does("origin", "main")


class APullThatGitStops(_TwinPulls):

    def test_a_diverged_pull_with_ff_only(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does("--ff-only")

    def test_a_diverged_pull_with_nothing_configured(self):
        self.upstream_moves()
        self.open_moves()
        self.assert_pulls_as_git_does()

    def test_a_diverged_pull_under_pull_ff_only(self):
        self.upstream_moves()
        self.open_moves()
        self.git(self.open, "config", "pull.ff", "only")
        self.assert_pulls_as_git_does()

    def test_a_conflicting_pull_that_merges(self):
        self.both_edit_kept()
        self.assert_pulls_as_git_does("--no-rebase")

    def test_a_conflicting_pull_that_rebases(self):
        self.both_edit_kept()
        self.assert_pulls_as_git_does("--rebase")

    def test_a_rebasing_pull_over_uncommitted_work(self):
        self.upstream_moves()
        self.open_moves()
        self.write(self.open, "kept.txt", "changed, not committed\n")
        self.assert_pulls_as_git_does("--rebase")

    def test_a_pull_while_a_merge_is_unfinished(self):
        self.upstream_moves()
        self.open_moves()
        self.git(self.open, "fetch", "-q")
        self.git(self.open, "merge", "--no-commit", "--no-ff", "origin/main")
        self.upstream_moves("later.txt", "later\n")
        self.assert_pulls_as_git_does("--no-rebase")

    def test_a_pull_with_no_upstream(self):
        self.upstream_moves()
        self.git(self.open, "checkout", "-q", "-b", "untracked-branch")
        self.assert_pulls_as_git_does()

    def test_a_pull_with_an_invalid_rebase_setting(self):
        self.upstream_moves()
        self.git(self.open, "config", "pull.rebase", "sometimes")
        self.assert_pulls_as_git_does()

    def test_a_pull_whose_setting_is_a_number_git_refuses(self):
        self.upstream_moves()
        self.open_moves()
        for value in ("1_0", "\uff11", "1 ", "08", "0x", "2g", "2147483648"):
            for key in ("pull.rebase", "pull.ff"):
                with self.subTest(key=key, value=value):
                    self.assert_pulls_as_git_does(settings=(f"{key}={value}",))


class ASettingIsReadAsGitReadsIt(_TwinPulls):

    def test_each_boolean_or_number_git_takes_or_refuses(self):
        for value in ("1", "0", "-1", "+1", " 1", "1 ", "1_0", "\uff11", "0x10", "0X1f", "0x", "0xg", "08",
                      "010", "1k", "1K", "2g", "1kb", "2147483647", "2147483648", "-2147483648",
                      "-2147483649", "99999999999999999999", "", "k", "- 1", "TRUE", "Off", "maybe"):
            with self.subTest(value=value):
                done = self.git_may_fail(self.open, "-c", f"pull.rebase={value}", "config", "--type=bool",
                                         "--get", "pull.rebase")
                self.assertEqual(pull_options.parse_maybe_bool(value) is not None, done.returncode == 0)


class APullWithAnOptionAReplayCannotHonourIsAsked(_TwinPulls):

    def test_each_option_that_runs_a_program_or_reaches_beyond_the_copy(self):
        self.upstream_moves()
        for args in (["--edit"], ["--upload-pack=git-upload-pack"], ["--verify-signatures"],
                     ["--recurse-submodules"], ["--recurse-submodules=on-demand"], ["--set-upstream"],
                     ["--rebase=interactive"], ["-ri"], ["-s", "custom"]):
            with self.subTest(args=args):
                self.assert_asked(*args)

    def test_a_strategy_setting_that_names_a_strategy_git_does_not_build_in(self):
        self.upstream_moves()
        for setting in ("pull.twohead=custom", "pull.octopus=custom", "pull.twohead=ort custom",
                        "Pull.TwoHead=custom"):
            with self.subTest(setting=setting):
                self.assert_asked("--no-rebase", settings=(setting,))

    def test_a_merge_given_a_strategy_setting_git_does_not_build_in(self):
        command = typed_command.read(["-c", "pull.twohead=custom", "merge", "origin/main"])
        self.assertEqual(replay.refusal(command), replay.RUNS_OTHER_COMMANDS)

    def test_words_after_a_double_dash_that_the_fetch_reads_as_options(self):
        self.upstream_moves()
        for args in (["origin", "--", "--upload-pack=git-upload-pack"], ["origin", "--", "--set-upstream"],
                     ["origin", "--", "--recurse-submodules"], ["--", "--upload-pack=git-upload-pack"],
                     ["origin", "--", "main", "-t"]):
            with self.subTest(args=args):
                self.assert_asked(*args)

    def test_merge_options_given_for_a_branch_on_the_command_line(self):
        self.upstream_moves()
        self.open_moves()
        for value in ("-s evil", "--no-ff"):
            with self.subTest(value=value):
                self.assert_asked("--no-rebase", settings=(f"branch.main.mergeOptions={value}",))
                command = typed_command.read(["-c", f"branch.main.mergeoptions={value}", "merge", "origin/main"])
                self.assertEqual(replay.refusal(command), replay.MERGE_OPTIONS_SET)

    def test_merge_options_set_for_a_branch_in_the_folder_or_the_operators_settings(self):
        self.upstream_moves()
        self.open_moves()
        self.git(self.open, "config", "branch.main.mergeOptions", "--no-ff")
        self.assertEqual(self._replayed(), replay.MERGE_OPTIONS_SET)
        self.assertEqual(self._merged("origin/main"), replay.MERGE_OPTIONS_SET)
        self.git(self.open, "config", "--unset", "branch.main.mergeOptions")
        settings = self.root / "global.gitconfig"
        settings.write_text('[branch "main"]\n\tmergeOptions = --no-ff\n', encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
            self.assertEqual(self._replayed(), replay.MERGE_OPTIONS_SET)
            self.assertEqual(self._merged("origin/main"), replay.MERGE_OPTIONS_SET)

    def test_a_merge_strategy_set_in_the_folder_or_the_operators_settings(self):
        self.upstream_moves()
        self.open_moves()
        for key in ("pull.twohead", "pull.octopus"):
            with self.subTest(key=key):
                self.git(self.open, "config", key, "ours")
                self.assertEqual(self._replayed(), replay.MERGE_OPTIONS_SET)
                self.assertEqual(self._merged("origin/main"), replay.MERGE_OPTIONS_SET)
                self.git(self.open, "config", "--unset", key)
        settings = self.root / "global.gitconfig"
        settings.write_text("[pull]\n\ttwohead = custom\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
            self.assertEqual(self._replayed(), replay.MERGE_OPTIONS_SET)
            self.assertEqual(self._merged("origin/main"), replay.MERGE_OPTIONS_SET)

    def test_a_pull_whose_settings_update_submodules(self):
        self.upstream_moves()
        self.git(self.open, "config", "submodule.recurse", "true")
        self.assert_asked()
        self.git(self.open, "config", "--unset", "submodule.recurse")
        self.assert_asked(settings=("submodule.recurse=true",))

    def test_a_pull_that_turns_off_the_submodule_updates_its_settings_ask_for(self):
        self.upstream_moves()
        self.git(self.open, "config", "submodule.recurse", "true")
        self.assert_pulls_as_git_does("--no-recurse-submodules")

    def _merged(self, *args: str):
        self.git(self.open, "fetch", "-q")
        command = typed_command.read(["merge", *args])
        location = replay.locate(self.open, command)
        holding = replay.reproduce(location, self.into, command, with_files=True)
        if isinstance(holding, str):
            return holding
        return replay.replay(holding, command, ())

    def test_an_interactive_rebase_its_settings_ask_for(self):
        self.upstream_moves()
        for key in ("pull.rebase", "branch.main.rebase"):
            with self.subTest(key=key):
                self.git(self.open, "config", key, "interactive")
                self.assert_asked()
                self.git(self.open, "config", "--unset", key)

    def test_the_same_options_turned_off_are_replayed(self):
        self.upstream_moves()
        self.assert_pulls_as_git_does("--edit", "--no-edit", "--recurse-submodules=no", "--set-upstream",
                                      "--no-set-upstream", "--no-verify-signatures")


class APullFollowsTheGitItRunsWith(_TwinPulls):
    """Where git's pull changed between versions, the replay does what the git saw runs does."""

    def _replayed_with(self, version: "tuple[int, int, int] | None", *args: str):
        with mock.patch.object(git_version, "running", return_value=version):
            return self._replayed(*args)

    def test_a_branch_only_ahead_counts_as_diverged_before_git_2_34_1(self):
        self.open_moves()
        stopped = self._replayed_with((2, 34, 0))
        self.assertFalse(stopped.finished)
        self.assertIn("Need to specify how to reconcile divergent branches", "".join(stopped.output))
        self.assertTrue(self._replayed_with((2, 34, 1)).finished)

    def test_pull_autostash_is_read_from_git_2_51(self):
        self.upstream_moves()
        self.open_moves()
        self.write(self.open, "local.txt", "local, changed\n")
        self.git(self.open, "config", "pull.autostash", "true")
        stopped = self._replayed_with((2, 50, 1), "--rebase")
        self.assertFalse(stopped.finished)
        self.assertIn("You have unstaged changes", "".join(stopped.output))
        self.assertTrue(self._replayed_with((2, 51, 0), "--rebase").finished)

    def test_an_option_pull_takes_only_in_a_later_git_stops_it(self):
        self.upstream_moves()
        stopped = self._replayed_with((2, 50, 0), "--compact-summary")
        self.assertFalse(stopped.finished)
        self.assertFalse(stopped.refs, "git stops before it fetches")

    def test_a_git_whose_version_cannot_be_read_is_asked_about(self):
        self.upstream_moves()
        self.assertIsInstance(self._replayed_with(None), str)
