#!/usr/bin/env python3
"""The options of `git pull` read the way git's own pull reads them, from
`lib/data/git_pull_forwards.json`: the setting each option sets, the words pull hands its fetch, its
merge and its rebase, the options a replay cannot honour, and the git versions pull changed in."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from stayawake.lib.git import subcommand_options

TABLE_FILE = Path(__file__).resolve().parent.parent / "data" / "git_pull_forwards.json"
RUNS_A_PROGRAM = "runs a program"
UPDATES_SUBMODULES = "updates submodules"
SETS_THE_UPSTREAM = "sets the upstream"
NAMES_AN_OPTION_AS_A_REFSPEC = "names an option as a repository or refspec"
_C_SPACE = " \t\n\v\f\r"
_DIGITS_IN_BASE = {8: "01234567", 10: "0123456789", 16: "0123456789abcdefABCDEF"}
_UNITS = {"": 1, "k": 1 << 10, "K": 1 << 10, "m": 1 << 20, "M": 1 << 20, "g": 1 << 30, "G": 1 << 30}
_INT_MIN, _INT_MAX = -(1 << 31), (1 << 31) - 1
REBASE_FALSE = "false"
REBASE_TRUE = "true"
REBASE_MERGES = "merges"
REBASE_INTERACTIVE = "interactive"
RECURSION_OFF = "no"
FETCH, MERGE, REBASE = "fetch", "merge", "rebase"
_RECURSION_ON = "on"
_RECURSION_ON_DEMAND = "on-demand"
_USAGE = "usage: git pull [<options>] [<repository> [<refspec>...]]"


@dataclass(frozen=True)
class Setting:
    """One setting of git's pull: its name, how pull reads the options that set it, those options, and
    for a switch the word handed on when it is on and when it is off, "" for none."""

    name: str
    reads: str
    options: tuple[str, ...]
    when_on: str = ""
    when_off: str = ""


@dataclass(frozen=True)
class _Table:
    """The pull table: each setting by name, each option with its setting, the long name pull spells
    it with and whether it is the `--no-` form, the settings each step takes in order, the setting
    that makes a replay ask when it is on, the version each behaviour changed in, and the version pull
    first takes an option in."""

    settings: dict
    options: dict
    takes: dict
    asks_when_on: dict
    changed_in: dict
    taken_since: dict


def version_of(text: str) -> tuple[int, ...]:
    """Read a dotted version. Takes it, such as "2.34.1". Returns its numbers."""
    return tuple(int(part) for part in text.split("."))


def _load(path: Path) -> _Table:
    """Read the pull table. Takes its file. Returns it."""
    table = json.loads(path.read_text(encoding="utf-8"))
    settings = {name: Setting(name, entry["reads"], tuple(entry["options"]), entry.get("when_on", ""),
                              entry.get("when_off", "")) for name, entry in table["settings"].items()}
    long_names = table["long_names"]
    options = {}
    for setting in settings.values():
        for option in setting.options:
            options[option] = (setting, long_names.get(option, option), False)
            if option.startswith("--"):
                options["--no-" + option[2:]] = (setting, option, True)
    takes = {step: tuple(table[f"{step}_takes"]) for step in (FETCH, MERGE, REBASE)}
    return _Table(settings, options, takes, dict(table["asks_when_on"]),
                  {change: version_of(version) for change, version in table["changed_in"].items()},
                  {option: version_of(version) for option, version in table["pull_takes_it_since"].items()})


TABLE = _load(TABLE_FILE)


def parse_maybe_bool(value: "str | None") -> "bool | None":
    """Read a value the way git reads a boolean that may be something else. Takes the value, None
    for a key given with no value. Returns True or False, or None for a value that is not a
    boolean."""
    if value is None:
        return True
    lowered = value.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off", ""):
        return False
    number = _integer(value)
    return None if number is None else number != 0


def _integer(text: str) -> "int | None":
    """Read an integer the way git reads one in a setting: C `strtoimax` in base 0, then an optional
    k, m or g, within the range of a C int. Takes the text. Returns the number, or None for text
    git refuses."""
    body = text.lstrip(_C_SPACE)
    sign = -1 if body[:1] == "-" else 1
    body = body[1:] if body[:1] in ("-", "+") else body
    if body[:2] in ("0x", "0X") and len(body) > 2 and body[2] in _DIGITS_IN_BASE[16]:
        base, body = 16, body[2:]
    else:
        base = 8 if body[:1] == "0" else 10
    count = 0
    while count < len(body) and body[count] in _DIGITS_IN_BASE[base]:
        count += 1
    unit = _UNITS.get(body[count:])
    if count == 0 or unit is None:
        return None
    number = sign * int(body[:count], base) * unit
    return number if _INT_MIN <= number <= _INT_MAX else None


def parse_rebase(value: "str | None") -> "str | None":
    """Read a `--rebase` or `pull.rebase` value the way git does. Takes the value, None for one given
    with no value. Returns false, true, merges or interactive, or None for a value git refuses."""
    boolean = parse_maybe_bool(value)
    if boolean is not None:
        return REBASE_TRUE if boolean else REBASE_FALSE
    if value in ("merges", "m"):
        return REBASE_MERGES
    if value in ("interactive", "i"):
        return REBASE_INTERACTIVE
    return None


def _parse_recursion(value: "str | None") -> str:
    """Read a `--recurse-submodules` value the way git does. Takes the value, None for none. Returns
    on, no or on-demand, or the value itself when git refuses it."""
    boolean = parse_maybe_bool(value)
    if boolean is not None:
        return _RECURSION_ON if boolean else RECURSION_OFF
    return _RECURSION_ON_DEMAND if value == _RECURSION_ON_DEMAND else str(value)


def _handed_on(spelled: str, negated: bool, value: "str | None") -> str:
    """Spell an option the way git's pull hands it on. Takes the long name, or the short one when it
    has none, whether it was given in its `--no-` form, and its value. Returns the word."""
    if negated:
        return "--no-" + spelled[2:]
    if spelled.startswith("--"):
        return spelled if value is None else f"{spelled}={value}"
    return spelled + (value or "")


@dataclass(frozen=True)
class PullReading:
    """A pull's arguments read the way git's pull reads them: each setting's value by name, the
    repository and refspecs, the long name of each option given, and what git says when it refuses
    the options before doing anything, "" when it takes them."""

    values: dict
    words: tuple[str, ...]
    named: tuple[str, ...]
    refused: str = ""

    @property
    def repository(self) -> "str | None":
        """Return the repository the pull names, or None when it names none."""
        return self.words[0] if self.words else None

    @property
    def refspecs(self) -> tuple[str, ...]:
        """Return the refspecs the pull names."""
        return self.words[1:]

    def value(self, setting: str):
        """Return a setting's value, None for a setting no option set."""
        return self.values.get(setting)

    def handed_to(self, step: str, **resolved) -> list[str]:
        """List the words git's pull hands one of its steps, in the order it hands them. Takes the
        step, fetch, merge or rebase, and the settings pull resolved from its configuration, by
        name. Returns the words."""
        words: list[str] = []
        for name in TABLE.takes[step]:
            value = resolved[name] if name in resolved else self.values.get(name)
            words += _words(TABLE.settings[name], value)
        return words

    def taken_only_after(self, version: tuple[int, ...]) -> str:
        """Name the first option given that git's pull takes only in a later version. Takes the
        version. Returns the option, or "" when the version takes them all."""
        return next((name for name in self.named if TABLE.taken_since.get(name, ()) > version), "")

    def cannot_be_replayed(self) -> str:
        """Say what a replay cannot honour in these options. Returns runs a program, updates
        submodules, sets the upstream or names an option as a repository or refspec, or "" when it
        honours them all."""
        if any(word.startswith("-") for word in self.words):
            return NAMES_AN_OPTION_AS_A_REFSPEC
        for name, kind in TABLE.asks_when_on.items():
            if _is_on(TABLE.settings[name], self.values.get(name)):
                return kind
        return RUNS_A_PROGRAM if self.values.get("rebase") == REBASE_INTERACTIVE else ""


def _words(setting: Setting, value) -> list[str]:
    """Spell one setting the way git's pull hands it on. Takes the setting and its value. Returns
    the words, none when it is unset."""
    if value is None:
        return []
    if setting.reads == "verbosity":
        return ["-v"] * value if value > 0 else ["-q"] * -value
    if setting.reads == "last":
        return [value]
    if setting.reads == "every":
        return list(value)
    if setting.reads == "count":
        return [next(option for option in setting.options if not option.startswith("--"))] * value
    if setting.reads == "switch":
        word = setting.when_on if value else setting.when_off
        return [word] if word else []
    if setting.reads == "text":
        return [f"{setting.options[0]}={value}"]
    if setting.reads == "rebase":
        return {REBASE_MERGES: ["--rebase-merges"], REBASE_INTERACTIVE: ["--interactive"]}.get(value, [])
    return [f"--recurse-submodules={value}"]


def _is_on(setting: Setting, value) -> bool:
    """Tell whether a setting is on. Takes the setting and its value. Returns the answer."""
    if value is None:
        return False
    if setting.reads == "last":
        return not value.startswith("--no-")
    if setting.reads == "recursion":
        return value != RECURSION_OFF
    return bool(value)


def _read_one(setting: Setting, spelled: str, negated: bool, value: "str | None", before):
    """Set one setting from one option the way git's pull does. Takes the setting, the option's long
    name, whether it was given in its `--no-` form, its value and the setting's value before. Returns
    the new value, or None for a `--rebase` value git refuses."""
    if setting.reads == "verbosity":
        level = before or 0
        if negated:
            return 0
        if spelled == "--verbose":
            return level + 1 if level >= 0 else 1
        return level - 1 if level <= 0 else -1
    if setting.reads == "last":
        return _handed_on(spelled, negated, value)
    if setting.reads == "every":
        return (*(before or ()), _handed_on(spelled, negated, value))
    if setting.reads == "count":
        return 0 if negated else (before or 0) + 1
    if setting.reads == "switch":
        return not negated
    if setting.reads == "text":
        return None if negated else value
    if setting.reads == "rebase":
        return REBASE_FALSE if negated else parse_rebase(value)
    return RECURSION_OFF if negated else _parse_recursion(value)


def read(args: list[str]) -> "PullReading | None":
    """Read a pull's arguments the way git's pull does. Takes the arguments. Returns the reading, or
    None when they give an option the table does not hold."""
    resolved = subcommand_options.resolve("pull", args)
    if resolved is None:
        return None
    values: dict = {}
    named: list[str] = []
    for given in resolved.options:
        if given.name in subcommand_options.EVERY_SUBCOMMAND_TAKES:
            return PullReading(values, resolved.words, tuple(named), _USAGE)
        found = TABLE.options.get(given.name)
        if found is None:
            return None
        setting, spelled, negated = found
        named.append(spelled)
        values[setting.name] = _read_one(setting, spelled, negated, given.value, values.get(setting.name))
        if setting.reads == "rebase" and values[setting.name] is None:
            values.pop(setting.name)
            return PullReading(values, resolved.words, tuple(named),
                               f"error: invalid value for '--rebase': '{given.value}'")
    return PullReading(values, resolved.words, tuple(named))
