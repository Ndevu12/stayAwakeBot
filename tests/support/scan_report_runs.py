"""Runs `saw scan` with main's command line in this process and with the Rust probe in a process of its
own, in one environment and one folder, the clock pinned, and reads what each run wrote: both streams,
the exit status, and every entry under the folders a run writes to, a kept folder named by its purpose."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import warnings
from pathlib import Path
from unittest import mock

from stayawake.bots.security.service import run as scan_service
from stayawake.cli import dispatch
from stayawake.utils.release import RELEASE

# 2026-12-15T12:00:00Z: the probe's clock and the moment main's report is written at.
NOW = [1_797_336_000_000_000, 0]
GENERATED_AT = "2026-12-15T12:00:00+00:00"
# The variables a case sets for itself: the caller's own are dropped.
CASE_VARIABLES = ("NO_COLOR", "CLICOLOR_FORCE", "STAYAWAKE_REPORTS_DIR", "STAYAWAKE_STREAM", "STAYAWAKE_NO_STREAM",
                  "NO_STREAM", "SAW_ADVISORY_CACHE_DIR", "SAW_PROGRESS", "COLUMNS")


def environment(home_variables: dict, extra: dict) -> dict:
    """Build a run's environment: the caller's, less the variables a case sets, with the home's and
    the case's. Takes the home's variables and the case's. Returns the environment."""
    kept = {name: value for name, value in os.environ.items() if name not in CASE_VARIABLES}
    return {**kept, **home_variables, **extra}


def mains_run(argv: list[str], variables: dict, folder: Path) -> dict:
    """Run main's `saw scan` in a folder and an environment. Takes the arguments after `scan`, the
    environment and the folder. Returns both streams and the exit status."""
    out, err = io.StringIO(), io.StringIO()
    here = os.getcwd()
    os.chdir(folder)
    try:
        with mock.patch.dict(os.environ, variables, clear=True), \
                mock.patch.object(scan_service, "now_iso", lambda: GENERATED_AT), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            status = dispatch.main(["scan", *argv])
    finally:
        os.chdir(here)
    return {"stdout": out.getvalue(), "stderr": err.getvalue(), "status": status}


def rusts_run(probe: Path, argv: list[str], variables: dict, folder: Path, answers: list | None = None) -> dict:
    """Run the Rust `saw scan` through its probe in a folder and an environment, each request it sends answered
    from `answers` when given. Gives both streams, the exit status, and the requests sent when answers are given."""
    request = {"argv": ["scan", *argv], "now": NOW, "release": RELEASE}
    if answers is not None:
        request["answers"] = answers
    done = subprocess.run([str(probe)], input=json.dumps(request), capture_output=True, text=True, encoding="utf-8",
                          cwd=folder, env=variables, check=True)
    return json.loads(done.stdout)


def entries(folder: Path) -> dict:
    """Read every entry under a folder: a file's mode and text, a link's target, a folder's mode.
    Takes the folder. Returns them by path inside it."""
    found = {}
    for path in sorted(folder.rglob("*")):
        inside = path.relative_to(folder).as_posix()
        mode = oct(path.lstat().st_mode & 0o777)
        if path.is_symlink():
            found[inside] = ["link", os.readlink(path)]
        elif path.is_dir():
            found[inside] = ["folder", mode]
        else:
            found[inside] = [mode, path.read_bytes().decode("utf-8", "replace")]
    return found


def kept_by_purpose(answer: dict, kept_home: Path) -> dict:
    """Name each folder a run kept for the operator by its purpose, in the streams and the entries.
    Takes the run's answer and saw's kept-reports folder. Returns the entries of the kept folders."""
    found = {}
    for purpose in sorted(kept_home.iterdir()) if kept_home.is_dir() else []:
        for index, kept in enumerate(sorted(purpose.iterdir())):
            named = f"<kept {purpose.name} {index}>"
            for stream in ("stdout", "stderr"):
                answer[stream] = answer[stream].replace(str(kept), named)
            found[named] = [oct(kept.stat().st_mode & 0o777), entries(kept)]
    return found


def reset(*folders: Path) -> None:
    """Remove folders a run writes to. Takes them."""
    for folder in folders:
        if folder.is_symlink() or folder.is_file():
            folder.unlink()
        elif folder.exists():
            for inside in [folder, *folder.rglob("*")]:
                if inside.is_dir() and not inside.is_symlink():
                    inside.chmod(0o700)
            shutil.rmtree(folder)
