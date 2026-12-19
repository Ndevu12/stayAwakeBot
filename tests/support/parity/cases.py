"""Makes one test class per row file (`govern.yml` gives GovernMatchesMain), one `test_<row name>`
per row: it builds twin sandboxes from the row, runs every step on both and compares them."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.parity.compare import differences
from tests.support.parity.normalise import Normaliser
from tests.support.parity.rows import load_rows, row_files
from tests.support.parity.sandbox import Sandbox
from tests.support.parity.sides import SIDES, run_side
from tests.support.parity.snapshots import answer_of

PLATFORM_NAMES = {"linux": "linux", "darwin": "macos", "win32": "windows"}


def this_platform() -> str:
    """Name this platform as rows name it."""
    return PLATFORM_NAMES.get(sys.platform, sys.platform)


def normalised_answer(sandbox, done, step) -> dict:
    """Read one side's compared fields after a step and set aside its volatile values."""
    normaliser = Normaliser(sandbox.root, step.normalise)
    answer = normaliser(answer_of(sandbox, done, step.compare))
    for field, value in answer.items():
        if field.startswith(("records:", "no-records:")):
            answer[field] = sorted(value, key=lambda body: json.dumps(body, sort_keys=True))
    return answer


def check_records_named(case: unittest.TestCase, name: str, index: int, compared: tuple, main_answer: dict) -> None:
    """Fail a step whose records:<glob> matches nothing on main's side, or whose no-records:<glob> does."""
    for field in compared:
        if field.startswith("records:") and not main_answer[field]:
            case.fail(f"{name}, step {index}: {field} matched no record on main's side, so it compares nothing")
        if field.startswith("no-records:") and main_answer[field]:
            case.fail(f"{name}, step {index}: {field} found records on main's side")


def run_row(case: unittest.TestCase, row) -> None:
    """Build both sandboxes from a row, run its steps on each and compare them after every step."""
    made = tempfile.TemporaryDirectory(prefix="saw-parity-")
    case.addCleanup(made.cleanup)
    base = Path(os.path.realpath(made.name))
    sandboxes = {side: Sandbox.built(base / side, row.home, row.folder) for side in SIDES}
    for index, step in enumerate(row.steps):
        answers = {side: normalised_answer(sandbox, run_side(sandbox, side, step.run), step)
                   for side, sandbox in sandboxes.items()}
        check_records_named(case, row.name, index, step.compare, answers["main"])
        found = differences(row.name, index, step.run.argv, answers["main"], answers["rust"])
        if found:
            case.fail(f"{row.source.name}: main and the Rust differ\n" + "\n\n".join(found))


def row_test(row):
    """Make the test method for one row: skipped off its platforms, expected to fail when it names a
    known difference."""
    def test(self):
        run_row(self, row)
    test.__name__ = row.method_name
    test.__doc__ = f"{row.name} ({row.source.name})"
    if row.platforms and this_platform() not in row.platforms:
        test = unittest.skip(f"runs on {', '.join(row.platforms)} only")(test)
    elif row.known_difference:
        test = unittest.expectedFailure(test)
    return test


def class_name(path: Path) -> str:
    """Name a row file's test class: `fix_amend.yml` gives FixAmendMatchesMain."""
    return "".join(part.capitalize() for part in path.stem.replace("-", "_").split("_")) + "MatchesMain"


def parity_case(path: Path, module: str) -> type:
    """Make the test class for one row file in a test module. Returns it."""
    rows = load_rows(path)
    methods = {row.method_name: row_test(row) for row in rows}
    made = type(class_name(path), (unittest.TestCase,), {"maxDiff": None, "rows": rows, **methods, "__module__": module,
                                                         "__doc__": f"Rows of {path.name}, main against the Rust."})
    available = shutil.which("cargo") and os.name == "posix"
    return unittest.skipUnless(available, "cargo is not installed")(made)


def parity_cases(module: str) -> dict:
    """Make one test class per row file in a test module. Returns them by name."""
    return {made.__name__: made for made in (parity_case(path, module) for path in row_files())}
