"""main's command tree, walked: every command, and command lines that exercise every option it takes."""
import argparse

from stayawake.cli import argtypes, dispatch
from stayawake.cli.helptext import examples_block

SAMPLE_BY_TYPE = {argtypes.seconds: "5", argtypes.jobs: "2", int: "7"}
INT_SAMPLES = ["x", " 8 ", "1_0", "-3", "+4", "1__0", "_1", ""]
# What the rebuild's `--fail` says where it also fails on a check that gave no answer: main's words, then its own.
FAILS_ON_MORE = {
    ("audit",): ("or if --repo", "if your git credential file could not be read, or if --repo"),
    ("guard", "check"): ("stale, or not required", "stale, not required, or could not be read in full or compared with the latest release"),
}


def _subparser(parser: argparse.ArgumentParser, name: str) -> argparse.ArgumentParser:
    action = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    return action.choices[name]


def _say_what_else_fails(parser: argparse.ArgumentParser) -> None:
    """Reword main's `--fail` lines where the rebuild fails on more."""
    for path, (mains, ours) in FAILS_ON_MORE.items():
        command = parser
        for name in path:
            command = _subparser(command, name)
        fail = next(action for action in command._actions if "--fail" in action.option_strings)
        assert mains in fail.help, f"main's `--fail` help of {' '.join(path)} changed: {fail.help}"
        fail.help = fail.help.replace(mains, ours)


def main_parser() -> argparse.ArgumentParser:
    """Build main's parser with what the rebuild adds beyond main: `--json` on `saw db update` and
    `saw db status`, and the `--fail` lines of `FAILS_ON_MORE`."""
    parser = dispatch.build_parser()
    _say_what_else_fails(parser)
    update = _subparser(_subparser(parser, "db"), "update")
    update.add_argument("--json", action="store_true", help="machine-readable output")
    update.epilog = examples_block([
        ("saw db update", "every supported ecosystem"),
        ("saw db update -e npm -e pypi", "just npm + PyPI"),
        ("saw db update --cache-dir ./advisories", "into a specific cache"),
        ("saw db update --json", "what the update did, for a program to read"),
    ])
    status = _subparser(_subparser(parser, "db"), "status")
    status.add_argument("--json", action="store_true", help="machine-readable output")
    status.epilog = examples_block([
        ("saw db status", "snapshot, age, counts, integrity"),
        ("saw db status --max-age-days 30", "CI gate: fail if it is stale"),
        ("saw db status --require-snapshot DIGEST", "pin a reproducible DB"),
        ("saw db status --json", "the health report, for a program to read"),
    ])
    return parser


def command_paths() -> list[tuple[list[str], argparse.ArgumentParser]]:
    """Return every command of main's tree, the root first, each with its command words."""
    found = []

    def walk(parser, path):
        found.append((path, parser))
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                seen = set()
                for sub in action.choices.values():
                    if id(sub) not in seen:
                        seen.add(id(sub))
                        walk(sub, path + [sub.prog.split()[-1]])

    walk(main_parser(), [])
    return found


def sample(action: argparse.Action) -> str:
    """Return a value an option accepts."""
    if action.choices:
        return list(action.choices)[0]
    return SAMPLE_BY_TYPE.get(action.type, "v")


def option_lines(base: list[str], action: argparse.Action) -> list[list[str]]:
    """Return command lines that give one option every way it can be given."""
    names = action.option_strings
    lines = []
    if action.nargs == 0:
        lines += [base + [name] for name in names]
        lines += [base + [names[-1] + "=x"]]
        lines += [base + [name + "x"] for name in names if len(name) == 2]
    else:
        value = sample(action)
        lines += [base + [name, value] for name in names]
        lines += [base + [names[-1]], base + [names[-1] + "=" + value], base + [names[-1], "--json"]]
        lines += [base + [name + value] for name in names if not name.startswith("--")]
        if action.choices:
            lines += [base + [names[-1], "zz"]]
        if action.type is int:
            lines += [base + [names[-1], number] for number in INT_SAMPLES]
        if isinstance(action, argparse._AppendAction):
            lines += [base + [names[0], "a", names[-1], "b"]]
    lines += [base + [name[:-1]] for name in names if name.startswith("--") and len(name) > 5]
    lines += [base + [name[:4]] for name in names if name.startswith("--") and len(name) > 5]
    return lines


def positional_lines(base: list[str], action: argparse.Action) -> list[list[str]]:
    """Return command lines that give one positional argument in every shape it takes."""
    lines = [base + ["w"], base + ["a", "b"], base + ["a", "--json"], base + ["--", "-x"], base + ["a", "--", "b"]]
    if action.choices:
        lines += [base + [list(action.choices)[0]], base + ["zz"]]
    if action.nargs == argparse.REMAINDER:
        lines += [base + ["x", "--zz", "y"], base + ["x", "-h"], base + ["--", "x"], base + ["x", "--", "--y"]]
    return lines


def command_lines() -> list[list[str]]:
    """Return command lines for every command of main's tree, covering each option and argument."""
    lines = []
    for path, parser in command_paths():
        required = []
        for action in parser._actions:
            if action.option_strings and action.required:
                required += [action.option_strings[0], sample(action)]
        for group in parser._mutually_exclusive_groups:
            if group.required:
                first = group._group_actions[0]
                required += [first.option_strings[0]] + ([] if first.nargs == 0 else [sample(first)])
        base = path + required
        lines += [path + ["-h"], path, base, base + ["--zz"], base + ["stray"], base + ["-zz"], base + ["-h", "--zz"]]
        for action in parser._actions:
            if isinstance(action, (argparse._HelpAction, argparse._VersionAction)):
                continue
            if isinstance(action, argparse._SubParsersAction):
                lines += [path + ["nope"], path + ["--", "nope"]]
                lines += [path + [name] for name in action.choices]
            elif action.option_strings:
                lines += option_lines(base, action)
            else:
                lines += positional_lines(base, action)
        for group in parser._mutually_exclusive_groups:
            both = []
            for action in group._group_actions:
                both += [action.option_strings[0]] + ([] if action.nargs == 0 else [sample(action)])
            lines += [path + both]
    unique = []
    for line in lines:
        if line not in unique:
            unique.append(line)
    return unique


def rest_of_line_names() -> set[str]:
    """Return the names of the arguments that take the rest of a command line, in any command."""
    return {action.dest for _, parser in command_paths() for action in parser._actions
            if not action.option_strings and action.nargs == argparse.REMAINDER}
