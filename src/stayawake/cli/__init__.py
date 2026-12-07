#!/usr/bin/env python3
"""`saw` — StayAwakeBot's terse, security-only command-line interface.

A thin ROUTING layer: the dispatcher ([dispatch.py]) wires together one module per
command ([commands/]) and forwards each verb to the security `service.*` / `remediator` /
`hygiene` functions — no detection or remediation logic lives here. `saw` is the single
entry point for the security bot (terminal-first, persists nothing by default). See
docs/reference/cli.md for the user guide.

The `saw` and `stayawake` console scripts both resolve to `main` below.
"""
from __future__ import annotations

import _thread
import importlib
import os
import signal
import sys
import time


def _deliver_a_swallowed_ctrl_c_again(unraisable) -> None:
    """Deliver a Ctrl-C again once the callback that swallowed it has returned, and pass anything
    else on to Python's own report. Takes what Python could not raise."""
    if unraisable.exc_type is KeyboardInterrupt:
        _thread.start_new_thread(_interrupt_main_shortly, ())
        return
    _python_reports_unraisable(unraisable)


def _interrupt_main_shortly() -> None:
    """Interrupt the main thread with a Ctrl-C after a moment."""
    time.sleep(0.001)
    _thread.interrupt_main(signal.SIGINT)


_python_reports_unraisable = sys.unraisablehook
sys.unraisablehook = _deliver_a_swallowed_ctrl_c_again


def _end_on_ctrl_c() -> None:
    """Say saw stopped, then end this process as a Ctrl-C ends a program. Never returns."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        print("saw: stopped.", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass
    if os.name == "posix":
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGINT)
    raise SystemExit(128 + signal.SIGINT)


try:
    from stayawake.cli._meta import DEFAULT_REPORTS, VERBS, __version__
except KeyboardInterrupt:
    _end_on_ctrl_c()

__all__ = ["main", "build_parser", "VERBS", "DEFAULT_REPORTS", "__version__"]


def main(argv: list[str] | None = None) -> int:
    """Run the saw command line. Takes the arguments (default: this process's own). Returns the
    exit status; a Ctrl-C ends saw with a one-line notice instead."""
    try:
        _keep_search_paths_off_the_working_directory()
        from stayawake.cli.dispatch import main as run

        return run(argv)
    except KeyboardInterrupt:
        _end_on_ctrl_c()


def _keep_search_paths_off_the_working_directory() -> None:
    """Remove the PATH and PYTHONPATH entries and the Python folder settings that mean the folder
    saw runs in, for every program saw starts and for saw's own later imports, and report each
    removal."""
    import os
    import site
    from pathlib import Path

    import stayawake
    from stayawake.utils import env, own_imports

    removed_path = env.path_off_the_working_directory()
    if removed_path:
        print(f"saw: PATH names the folder saw runs in ({_shown(removed_path)}). saw removed it for "
              "every program it starts. Use absolute folders in PATH.", file=sys.stderr)
    own_root = str(Path(stayawake.__file__).resolve().parents[1])
    removed_python_path = env.python_path_off_the_working_directory(keep=own_root)
    if removed_python_path:
        own_imports.forget_folders([os.path.abspath(entry or os.curdir) for entry in removed_python_path],
                                   keep=own_root)
        print(f"saw: PYTHONPATH names the folder saw runs in ({_shown(removed_python_path)}), so "
              "Python may have loaded code from it before saw started. saw removed it for every "
              "program it starts. Use absolute folders outside the one saw runs in, in PYTHONPATH.",
              file=sys.stderr)
    for name, value in env.python_folder_settings_off_the_working_directory().items():
        if name == env.PYTHONUSERBASE and site.USER_SITE:
            own_imports.forget_folders([site.USER_SITE], keep=own_root)
        if name == env.PYTHONPYCACHEPREFIX:
            own_imports.stop_reading_the_bytecode_cache_folder()
        print(f"saw: {name} names the folder saw runs in ({value!r}), so Python may have loaded code "
              "from it before saw started. saw removed it for every program it starts. Set "
              f"{name} to an absolute folder outside the one saw runs in.", file=sys.stderr)


def _shown(entries: list[str]) -> str:
    return ", ".join(repr(entry) for entry in entries)


def __getattr__(name: str):
    """Load `build_parser` or one of this package's modules on first use. Takes the name. Returns it."""
    if name == "build_parser":
        from stayawake.cli.dispatch import build_parser

        return build_parser
    try:
        return importlib.import_module(f"{__name__}.{name}")
    except ModuleNotFoundError as missing:
        if missing.name != f"{__name__}.{name}":
            raise
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
