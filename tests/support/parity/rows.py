"""Reads and checks the parity rows: each file under tests/support/data/parity holds a YAML list of
rows in the format below."""
# - name: what the row shows                  # the test is test_<name>
#   platforms: [linux]                        # optional: linux, macos, windows
#   known_difference: one line                # optional: the row is an expected failure
#   home: {.config/saw/x.json: "{}"}          # files placed in the sandbox home
#   folder: {files: {...}}                    # the working folder: plain files,
#   folder: {repository: [...]}               # or a git repository built step by step (`repository`)
#   run: {argv: [scan, "{folder}"], stdin: "", env: {NAME: value}, cwd: "{folder}"}
#   run: {argv: [...], tty: true, stdin: "y\n"}  # a pseudo-terminal as input, output and errors, the input
#                                             # typed there and ended, all it wrote read as its stderr
#   steps: [{run: {...}, compare: [...], normalise: [...]}]   # several runs in order, in place of run
#   compare: [output, stderr, exit, folder, home, origin, "records:<glob>", "no-records:<glob>"]   # default: output, stderr, exit
#   # records:<glob>: the records main writes, compared.
#   # no-records:<glob>: neither side writes one.
#   normalise: [object_ids, commit_dates, unchanged_redraws, "key:<name>", "pattern:<regex>"]
#
# A file maps a name to text, to bytes or to {content, mode} or {link}. In names, contents and argv,
# `!bytes "caf\xe9"` gives the bytes of each character's code point, and `!!binary` reads base64.
# Placeholders: {folder}, {home}, {origin}, {root}, {program:<name>}, a program the Rust build made,
# {sample:<path>}, the text of that file in the infected sample project, and {rev:<revision>}, the
# object the folder's repository names by it. Placeholders are filled in stdin too. A stdin naming
# {question_id} answers `--ask=jsonl`: each line goes out after the next question, that question's id in its place.
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROWS_FOLDER = Path(__file__).resolve().parents[1] / "data" / "parity"
ROW_KEYS = frozenset({"name", "platforms", "known_difference", "home", "folder", "run", "steps", "compare",
                      "normalise"})
RUN_KEYS = frozenset({"argv", "stdin", "env", "cwd", "tty"})
STEP_KEYS = frozenset({"run", "compare", "normalise"})
FOLDER_KEYS = frozenset({"files", "repository"})
FILE_KEYS = frozenset({"content", "mode", "link"})
COMPARED = frozenset({"output", "stderr", "exit", "folder", "home", "origin"})
COMPARED_BY_PREFIX = ("records:", "no-records:")
SET_ASIDE = frozenset({"object_ids", "commit_dates", "unchanged_redraws"})
SET_ASIDE_BY_PREFIX = ("key:", "pattern:")
PLATFORMS = frozenset({"linux", "macos", "windows"})
DEFAULT_COMPARE = ("output", "stderr", "exit")


class RowError(ValueError):
    """Says a row file does not follow the row format."""


class RowLoader(yaml.SafeLoader):
    """Reads YAML, `!bytes` giving the bytes of each character's code point."""


RowLoader.add_constructor("!bytes", lambda loader, node: loader.construct_scalar(node).encode("latin-1"))


@dataclass(frozen=True)
class Run:
    """Holds one command: the arguments after `saw`, its input, its extra environment, its folder and
    whether it runs on a pseudo-terminal."""
    argv: tuple
    stdin: "str | bytes | None" = None
    env: dict = field(default_factory=dict)
    cwd: str = "{folder}"
    tty: bool = False


@dataclass(frozen=True)
class Step:
    """Holds one command and the fields compared after it."""
    run: Run
    compare: tuple
    normalise: tuple


@dataclass(frozen=True)
class Row:
    """Holds one case: the sandbox both sides start from and the steps run on it."""
    name: str
    source: Path
    home: dict
    folder: dict
    steps: tuple
    platforms: tuple = ()
    known_difference: str = ""

    @property
    def method_name(self) -> str:
        return "test_" + re.sub(r"\W+", "_", self.name).strip("_").lower()


def row_files() -> list:
    """List the row files. Returns their paths."""
    return sorted(ROWS_FOLDER.glob("*.yml"))


def load_rows(path: Path) -> list:
    """Read and check every row in one file. Takes the file. Returns the rows."""
    listed = yaml.load(path.read_text(encoding="utf-8"), Loader=RowLoader) or []
    if not isinstance(listed, list):
        raise RowError(f"{path.name}: a row file holds a list of rows")
    rows = [_row(path, entry) for entry in listed]
    names = [row.method_name for row in rows]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        raise RowError(f"{path.name}: rows share a test name: {repeated}")
    return rows


def _row(path: Path, entry) -> Row:
    where = f"{path.name}: row {entry.get('name', '?') if isinstance(entry, dict) else entry!r}"
    _only(entry, ROW_KEYS, where)
    if not entry.get("name") or ("run" in entry) == ("steps" in entry):
        raise RowError(f"{where}: a row has a name and either run or steps")
    compare = _compared(entry.get("compare", DEFAULT_COMPARE), where)
    normalise = _set_aside(entry.get("normalise", ()), where)
    listed = [{"run": entry["run"]}] if "run" in entry else entry["steps"]
    steps = []
    for index, step in enumerate(listed):
        _only(step, STEP_KEYS, f"{where} step {index}")
        steps.append(Step(_run(step.get("run"), f"{where} step {index}"),
                          _compared(step.get("compare", compare), where),
                          normalise + _set_aside(step.get("normalise", ()), where)))
    platforms = tuple(entry.get("platforms", ()))
    if set(platforms) - PLATFORMS:
        raise RowError(f"{where}: platforms are among {sorted(PLATFORMS)}")
    folder = entry.get("folder") or {}
    _only(folder, FOLDER_KEYS, f"{where} folder")
    if len(folder) > 1:
        raise RowError(f"{where}: a folder is files or a repository, not both")
    return Row(str(entry["name"]), path, entry.get("home") or {}, folder, tuple(steps), platforms,
               str(entry.get("known_difference") or ""))


def _run(entry, where: str) -> Run:
    _only(entry, RUN_KEYS, f"{where} run")
    if not isinstance(entry.get("argv"), list):
        raise RowError(f"{where}: run names argv, a list")
    if not isinstance(entry.get("tty", False), bool):
        raise RowError(f"{where}: tty is true or false")
    return Run(tuple(entry["argv"]), entry.get("stdin"), dict(entry.get("env") or {}), entry.get("cwd", "{folder}"),
               entry.get("tty", False))


def _compared(fields, where: str) -> tuple:
    unknown = [item for item in fields if item not in COMPARED and not str(item).startswith(COMPARED_BY_PREFIX)]
    if unknown:
        raise RowError(f"{where}: compare names {unknown}; known: {sorted(COMPARED)}, records:<glob> and no-records:<glob>")
    return tuple(fields)


def _set_aside(names, where: str) -> tuple:
    unknown = [item for item in names if item not in SET_ASIDE and not str(item).startswith(SET_ASIDE_BY_PREFIX)]
    if unknown:
        raise RowError(f"{where}: normalise names {unknown}; known: {sorted(SET_ASIDE)}, key:<name>, pattern:<regex>")
    return tuple(names)


def _only(entry, allowed: frozenset, where: str) -> None:
    if not isinstance(entry, dict):
        raise RowError(f"{where}: expected a mapping, found {entry!r}")
    unknown = sorted(set(entry) - allowed)
    if unknown:
        raise RowError(f"{where}: unknown keys {unknown}; known: {sorted(allowed)}")
