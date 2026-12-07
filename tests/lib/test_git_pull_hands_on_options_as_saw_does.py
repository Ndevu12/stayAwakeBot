#!/usr/bin/env python3
"""saw's pull table holds every option the git under test's pull takes, and hands each one to the
fetch, merge and rebase the way that git's pull does: what saw would run is checked against what git
traces itself running."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess

from stayawake.lib.git import git_version, pull_options, subcommand_options
from tests.lib.test_git_reads_options_as_saw_does import _NEGATABLE, options_in_usage
from tests.support.gitrepo import GitSandbox

_VALUES = {"-s": "ort", "--strategy": "ort", "-X": "ignore-space-change", "--strategy-option": "ignore-space-change",
           "--cleanup": "strip", "--depth": "3", "--shallow-since": "2001-01-01", "--shallow-exclude": "nothing",
           "--deepen": "1", "-o": "first", "--server-option": "second", "--negotiation-tip": "main",
           "--negotiation-restrict": "main", "--negotiation-include": "main",
           "--refmap": "+refs/heads/*:refs/remotes/origin/*", "-j": "2", "--log": "2",
           "--recurse-submodules": "no", "-r": "merges"}
_RUNS_A_SIGNER = frozenset({"-S", "--gpg-sign"})
_TRACED = "trace: run_command: "


def _pull_help(repo) -> str:
    return subprocess.run(["git", "-C", str(repo), "pull", "--help-all"], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL).stdout


def _written(option: str) -> list[str]:
    """Write an option the way a person would type it, with the sample value it takes."""
    value = _VALUES.get(option)
    if value is None:
        return [option]
    if option.startswith("--"):
        return [f"{option}={value}"]
    if option in subcommand_options.LISTED["pull"].takes_the_rest_of_its_word:
        return [option + value]
    return [option, value]


class ThePullTableHoldsEveryOption(GitSandbox):

    def test_every_option_saw_reads_for_pull_has_a_setting(self):
        listed = subcommand_options.LISTED["pull"]
        every = listed.takes_the_next_word | listed.takes_the_rest_of_its_word | (listed.takes_no_word or frozenset())
        held = set(pull_options.TABLE.options)
        self.assertEqual(sorted(every - held - subcommand_options.EVERY_SUBCOMMAND_TAKES), [])

    def test_every_option_the_git_under_test_lists_for_pull_has_a_setting(self):
        usage = _pull_help(self.new_repo())
        listed = set(options_in_usage(usage)) | {"--no-" + name for name in _NEGATABLE.findall(usage)}
        self.assertTrue(listed, "git pull listed no options")
        self.assertEqual(sorted(listed - set(pull_options.TABLE.options) - subcommand_options.EVERY_SUBCOMMAND_TAKES),
                         [])

    def test_each_step_takes_only_settings_the_table_holds(self):
        for step, settings in pull_options.TABLE.takes.items():
            with self.subTest(step=step):
                self.assertEqual(sorted(set(settings) - set(pull_options.TABLE.settings)), [])
        self.assertEqual(sorted(set(pull_options.TABLE.asks_when_on) - set(pull_options.TABLE.settings)), [])


class GitsPullHandsOnWhatSawHandsOn(GitSandbox):
    """Each option, given to the git under test's pull, reaches its fetch, merge or rebase as saw
    hands it on."""

    def setUp(self):
        super().setUp()
        self.version = git_version.running()
        self.upstream = self.new_repo("upstream")
        self.write(self.upstream, "kept.txt", "kept\n")
        self.commit(self.upstream, "start")
        self.open = self.owned(self.root / "open")
        subprocess.run(["git", "clone", "-q", str(self.upstream), str(self.open)], check=True, capture_output=True,
                       stdin=subprocess.DEVNULL)
        for key, value in (("user.name", "Operator"), ("user.email", "operator@example.invalid"),
                           ("gc.auto", "0"), ("maintenance.auto", "false")):
            self.git(self.open, "config", key, value)
        self.write(self.upstream, "new.txt", "new\n")
        self.commit(self.upstream, "arrives")

    def _options_of(self, step: str) -> list[list[str]]:
        """List, per setting the step takes, every option that sets it which the git under test takes
        and a replay honours."""
        settings = []
        for name in pull_options.TABLE.takes[step]:
            options = [option for option, (setting, _spelled, negated) in pull_options.TABLE.options.items()
                       if setting.name == name and option not in _RUNS_A_SIGNER and option in self._listed()
                       and not self._newer(option) and self._honoured(option)]
            settings.append([option for option in options if option != "--no-rebase"])
        return settings

    def _honoured(self, option: str) -> bool:
        reading = pull_options.read(_written(option))
        return reading is not None and not reading.cannot_be_replayed()

    def _listed(self) -> frozenset[str]:
        listed = subcommand_options.LISTED["pull"]
        return listed.takes_the_next_word | listed.takes_the_rest_of_its_word | listed.takes_no_word

    def _newer(self, option: str) -> bool:
        spelled = pull_options.TABLE.options[option][1]
        return pull_options.TABLE.taken_since.get(spelled, ()) > self.version

    def _rounds(self, step: str) -> list[list[str]]:
        """Group the options a step takes into pulls, each setting set once per pull, until every
        option has been given."""
        settings = [options for options in self._options_of(step) if options]
        rounds = max(len(options) for options in settings)
        return [[word for options in settings for word in _written(options[turn % len(options)])]
                for turn in range(rounds)]

    def _traced(self, args: list[str], step: str) -> list[str]:
        """Run git's own pull with these arguments in a copy of the checkout and read the arguments
        it ran the step with."""
        twin = self.root / "twin"
        shutil.rmtree(twin, ignore_errors=True)
        shutil.copytree(self.open, twin, symlinks=True)
        done = subprocess.run(["git", "-C", str(twin), "pull", *args], capture_output=True, text=True,
                              env={**os.environ, "GIT_TRACE": "2", "GIT_EDITOR": "true", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, timeout=120)
        for line in done.stderr.splitlines():
            if _TRACED in line:
                words = shlex.split(line.split(_TRACED, 1)[1])
                if words[:2] == ["git", step]:
                    return words[1:]
        self.fail(f"git pull {args} ran no {step}: {done.stderr[-400:]}")

    def test_the_fetch_takes_what_saw_hands_it(self):
        for args in self._rounds(pull_options.FETCH):
            with self.subTest(args=args):
                reading = pull_options.read(args)
                self.assertEqual(self._traced(args, "fetch"),
                                 ["fetch", "--update-head-ok", *reading.handed_to(pull_options.FETCH)])

    def test_the_merge_takes_what_saw_hands_it(self):
        for args in self._rounds(pull_options.MERGE):
            args = ["--no-rebase", *args]
            with self.subTest(args=args):
                reading = pull_options.read(args)
                self.assertEqual(self._traced(args, "merge"),
                                 ["merge", *reading.handed_to(pull_options.MERGE), "FETCH_HEAD"])

    def test_the_rebase_takes_what_saw_hands_it(self):
        self.write(self.open, "local.txt", "local\n")
        self.commit(self.open, "local work")
        for args in self._rounds(pull_options.REBASE):
            with self.subTest(args=args):
                reading = pull_options.read(args)
                traced = self._traced(args, "rebase")
                self.assertEqual(traced[:traced.index("--onto")],
                                 ["rebase", *reading.handed_to(pull_options.REBASE)])
