#!/usr/bin/env python3
"""The one place stayawake reads the process environment."""
from __future__ import annotations

import contextlib
import os
import sys
from typing import Iterator, Mapping

from stayawake.utils.onpath import search_folder

GH_SECURITY_TOKEN = "GH_SECURITY_TOKEN"
GITHUB_TOKEN = "GITHUB_TOKEN"
GITHUB_REPOSITORY = "GITHUB_REPOSITORY"
SLACK_WEBHOOK_URL = "SLACK_WEBHOOK_URL"
STAYAWAKE_REPORTS_DIR = "STAYAWAKE_REPORTS_DIR"
SAW_ADVISORY_CACHE_DIR = "SAW_ADVISORY_CACHE_DIR"
XDG_CACHE_HOME = "XDG_CACHE_HOME"
XDG_CONFIG_HOME = "XDG_CONFIG_HOME"
XDG_STATE_HOME = "XDG_STATE_HOME"
SAW_AUTORUN_BASELINE = "SAW_AUTORUN_BASELINE"
SAW_HOOK_DISABLED = "SAW_HOOK_DISABLED"
SAW_GOVERN_SYSTEM = "SAW_GOVERN_SYSTEM"
SAW_GOVERN_HOLDING = "SAW_GOVERN_HOLDING"
SAW_GOVERN_DECISION = "SAW_GOVERN_DECISION"
GOVERN_ACTIVATION = (SAW_GOVERN_SYSTEM, SAW_GOVERN_HOLDING)
SAW_HOOK_TIMEOUT = "SAW_HOOK_TIMEOUT"
NO_COLOR = "NO_COLOR"
CLICOLOR_FORCE = "CLICOLOR_FORCE"
CI = "CI"
GITHUB_ACTIONS = "GITHUB_ACTIONS"
GITLAB_CI = "GITLAB_CI"
CIRCLECI = "CIRCLECI"
BUILDKITE = "BUILDKITE"
RUNNER_OS = "RUNNER_OS"
_RUNNER_MARKERS = (GITHUB_ACTIONS, GITLAB_CI, CIRCLECI, BUILDKITE, RUNNER_OS)
TERM = "TERM"
COLORTERM = "COLORTERM"
PAGER = "PAGER"
NO_STREAM = ("STAYAWAKE_NO_STREAM", "NO_STREAM")
STREAM = "STAYAWAKE_STREAM"
PYTHONPATH = "PYTHONPATH"
PATH = "PATH"
PYTHONSAFEPATH = "PYTHONSAFEPATH"
PYTHONHOME = "PYTHONHOME"
PYTHONUSERBASE = "PYTHONUSERBASE"
PYTHONPYCACHEPREFIX = "PYTHONPYCACHEPREFIX"
PYTHON_FOLDER_SETTINGS = (PYTHONHOME, PYTHONUSERBASE, PYTHONPYCACHEPREFIX)


def get(name: str, default: str | None = None) -> str | None:
    """Read one variable — the ONLY place `os.environ` is touched for app config. Strips
    surrounding whitespace and treats an empty/whitespace value as unset (→ `default`)."""
    val = os.environ.get(name)
    if val is None:
        return default
    val = val.strip()
    return val or default


@contextlib.contextmanager
def running_in(environment: Mapping[str, str]) -> Iterator[None]:
    """Within the block, make this process's environment exactly `environment`, and put the one it
    had back when the block ends. Takes the environment."""
    before = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(environment)
        yield
    finally:
        os.environ.clear()
        os.environ.update(before)


@contextlib.contextmanager
def child_pythons_ignore_the_working_directory() -> Iterator[None]:
    """Within the block, every Python this process starts leaves its working directory off its
    import path, so the folder saw runs in cannot supply the modules those Pythons load. The setting
    this process had comes back when the block ends."""
    before = os.environ.get(PYTHONSAFEPATH)
    os.environ[PYTHONSAFEPATH] = "1"
    try:
        yield
    finally:
        if before is None:
            os.environ.pop(PYTHONSAFEPATH, None)
        else:
            os.environ[PYTHONSAFEPATH] = before


def python_path_off_the_working_directory(keep: str | None = None, *,
                                          windows: bool | None = None) -> list[str]:
    """Remove from PYTHONPATH every entry that means the working directory or a folder in it: an
    empty or relative one, or an absolute one there. Takes the absolute folder saw itself was
    imported from, or None, which stays and takes the place of a removed entry that named it, and
    whether to read the entries by Windows' rules, or None for this system's. Returns the removed
    entries."""
    return _entries_off_the_working_directory(PYTHONPATH, keep, windows=_windows(windows),
                                              absolute_folders_there_count=True)


def python_folder_settings_off_the_working_directory(*, windows: bool | None = None) -> dict[str, str]:
    """Unset each of Python's folder settings, PYTHONHOME, PYTHONUSERBASE and PYTHONPYCACHEPREFIX,
    that names the working directory or a folder in it: a relative folder, or an absolute one there.
    An empty setting stays. Takes whether to read them by Windows' rules, or None for this
    system's. Returns each unset setting's value by its name."""
    windows = _windows(windows)
    unset: dict[str, str] = {}
    for name in PYTHON_FOLDER_SETTINGS:
        value = os.environ.get(name)
        if not value:
            continue
        folders = value.split(_separator(windows)) if name == PYTHONHOME else [value]
        if any(names_the_working_folder(folder, windows=windows) for folder in folders):
            unset[name] = value
            del os.environ[name]
    return unset


def names_the_working_folder(entry: str, *, windows: bool | None = None) -> bool:
    """Tell whether a search setting's entry names the working directory or a folder in it: an
    empty or relative one, or an absolute one there. From the home folder or a folder above it, an
    absolute entry counts if it is the working directory itself and no other. Takes the entry and whether to read it by Windows' rules, or None for this system's. Returns
    the answer."""
    folder = search_folder(entry, windows=_windows(windows))
    if folder is None:
        return True
    return os.path.isabs(folder) and _is_the_working_folder_or_in_it(folder)


def _is_the_working_folder_or_in_it(folder: str) -> bool:
    """Tell whether the absolute `folder` is the working directory or a folder in it, counting only
    the working directory itself when that is the home folder or a folder above it. Takes the
    folder. Returns False when the working directory cannot be read."""
    try:
        working = os.path.normcase(os.path.realpath(os.getcwd()))
    except OSError:
        return False
    place = os.path.normcase(os.path.realpath(folder))
    home = os.path.expanduser("~")
    above_home = not home.startswith("~") and _holds(working, os.path.normcase(os.path.realpath(home)))
    if place == working or above_home:
        return place == working
    return _holds(working, place)


def _holds(folder: str, path: str) -> bool:
    """Tell whether `path` is `folder` or inside it. Takes both, normalised. Returns the answer."""
    try:
        return os.path.commonpath([folder, path]) == folder
    except ValueError:
        return False


def path_off_the_working_directory(*, windows: bool | None = None) -> list[str]:
    """Remove from PATH every entry that means the working directory or a folder in it, an empty or
    relative one. An entry stays exactly when the program lookup searches it. A PATH that is set but
    empty counts as one empty entry. When no absolute entry is left, PATH becomes the system's own
    program folders. Takes whether to read it by Windows' rules, or None for this system's. Returns
    the removed entries."""
    windows = _windows(windows)
    return _entries_off_the_working_directory(PATH, None, windows=windows, empty_value_is_an_entry=True,
                                              when_none_is_left=system_program_folders(windows=windows))


def system_program_folders(*, windows: bool | None = None) -> str | None:
    """Name the system's own program folders: the absolute folders of Python's default search path,
    or on Windows the system folder and the Windows folder. Takes whether to name Windows' folders,
    or None for this system's. Returns them joined as PATH holds them, or None when there are none."""
    windows = _windows(windows)
    if windows:
        windows_folder = os.environ.get("SystemRoot", "").rstrip("\\/")
        folders = [windows_folder + "\\System32", windows_folder] if windows_folder else []
    else:
        folders = os.defpath.split(os.pathsep)
    kept = [folder for folder in folders if search_folder(folder, windows=windows) is not None]
    return _separator(windows).join(kept) or None


def _windows(windows: bool | None) -> bool:
    """Tell whether Windows' rules apply. Takes the caller's choice, or None for this system's.
    Returns the answer."""
    return sys.platform == "win32" if windows is None else windows


def _separator(windows: bool) -> str:
    """Name the character that separates search path entries. Takes whether the rules are
    Windows'. Returns it."""
    return ";" if windows else ":"


def _entries_off_the_working_directory(name: str, keep: str | None, *, windows: bool,
                                       absolute_folders_there_count: bool = False,
                                       empty_value_is_an_entry: bool = False,
                                       when_none_is_left: str | None = None) -> list[str]:
    value = os.environ.get(name)
    if value is None or (not value and not empty_value_is_an_entry):
        return []
    entries = value.split(_separator(windows))

    def is_kept(entry: str) -> bool:
        if search_folder(entry, windows=windows) is None:
            return False
        if not absolute_folders_there_count or (keep and _names_folder(entry, keep)):
            return True
        return not names_the_working_folder(entry, windows=windows)

    stays = {entry: is_kept(entry) for entry in entries}
    removed = [entry for entry in entries if not stays[entry]]
    if not removed:
        return []
    kept: list[str] = []
    for entry in entries:
        if stays[entry]:
            kept.append(entry)
        elif keep and keep not in entries and keep not in kept and _names_folder(entry, keep):
            kept.append(keep)
    if kept:
        os.environ[name] = _separator(windows).join(kept)
    elif when_none_is_left:
        os.environ[name] = when_none_is_left
    else:
        del os.environ[name]
    return removed


def _names_folder(entry: str, folder: str) -> bool:
    """Tell whether the PYTHONPATH `entry` names `folder` from the working directory."""
    try:
        return os.path.samefile(os.path.abspath(entry or os.curdir), folder)
    except OSError:
        return False


def any_set(names) -> bool:
    """True when any of `names` holds a non-empty value (e.g. the NO_STREAM group)."""
    return any(get(n) for n in names)


def is_ephemeral_runner() -> bool:
    """True only when the host is clearly an EPHEMERAL CI runner. FAILS TOWARD WORKSTATION (False) when
    ambiguous or absent: the CI signal is attacker-forgeable, so it may only ever ADD runner
    context to an impact finding — never soften its severity/verdict/exit. Requires a runner-specific
    marker AND the absence of a persistent home, so container-on-a-workstation (real `$HOME`/SSH mounted
    through) stays 'workstation'."""
    return any_set(_RUNNER_MARKERS) and not _has_persistent_home()


def _has_persistent_home() -> bool:
    """A real workstation home carries private SSH keys an ephemeral runner image does not — the safe
    direction: a runner can't fake real keys, and if it somehow did the only effect is dropping a note.
    Lists names only, never reads key bytes."""
    from pathlib import Path
    home = get("HOME") or os.path.expanduser("~")
    try:
        return any(p.name.startswith("id_") and not p.name.endswith(".pub")
                   for p in (Path(home) / ".ssh").iterdir())
    except OSError:
        return False


# ── GitHub / Slack context (reused across the alerters + the remediator) ───────────────
def github_token() -> str | None:
    return get(GITHUB_TOKEN)


def github_repository() -> str | None:
    return get(GITHUB_REPOSITORY)


def github_slug() -> tuple[str, str] | None:
    """`(owner, name)` parsed from `GITHUB_REPOSITORY`, or None when unset or malformed — the
    single home for the `owner, name = repo.split('/', 1)` split several callers duplicated."""
    repo = github_repository()
    if repo and "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return owner, name
    return None


def slack_webhook() -> str | None:
    return get(SLACK_WEBHOOK_URL)


# ── behaviour toggles ──────────────────────────────────────────────────────────────────
def _truthy(value: str | None) -> bool:
    """A conventional on/off flag: on unless empty or an explicit off word (0/false/no/off)."""
    return (value or "").lower() not in ("", "0", "false", "no", "off")


def no_color() -> bool:
    """The NO_COLOR convention: any non-empty value disables colour output."""
    return bool(get(NO_COLOR))


def clicolor_force() -> bool:
    """CLICOLOR_FORCE: force colour on even when the stream is not a TTY (0/false/no/off = off)."""
    return _truthy(get(CLICOLOR_FORCE))


def is_ci() -> bool:
    """Running under a CI runner — suppress colour so captured logs stay plain text."""
    return _truthy(get(CI))


def stream_disabled() -> bool:
    """Say whether live output was asked off. Returns True when a NO_STREAM variable is set."""
    return any_set(NO_STREAM)


def stream_forced() -> bool:
    """Say whether STAYAWAKE_STREAM asks for live output. Returns False when it is unset or an
    explicit off word."""
    return _truthy(get(STREAM))


def hook_disabled() -> bool:
    """The scan-on-clone git hook is a no-op when SAW_HOOK_DISABLED is set to a truthy value —
    a per-shell kill-switch (e.g. bulk-cloning) that doesn't require `saw hook uninstall`."""
    return _truthy(get(SAW_HOOK_DISABLED))


_HOOK_TIMEOUT_DEFAULTS = {"pre-push": 20.0}


def hook_timeout(event: str | None = None) -> float:
    """Wall-clock budget (seconds) for one git-hook scan, so a giant clone or push can never hang
    git. `SAW_HOOK_TIMEOUT` overrides the default for every event (60s, 20s for a push);
    `0`/negative/invalid means no cap."""
    default = _HOOK_TIMEOUT_DEFAULTS.get(event or "", 60.0)
    raw = get(SAW_HOOK_TIMEOUT)
    if raw is None:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    return val if val > 0 else 0.0


def xdg_config_home() -> str:
    """`$XDG_CONFIG_HOME`, else `~/.config` (the XDG default) — base for saw's git-template dir."""
    return get(XDG_CONFIG_HOME) or os.path.join(os.path.expanduser("~"), ".config")


def xdg_cache_home() -> str:
    """`$XDG_CACHE_HOME`, else `~/.cache` (the XDG default) — base for saw's hook scan cache."""
    return get(XDG_CACHE_HOME) or os.path.join(os.path.expanduser("~"), ".cache")


def xdg_state_home() -> str:
    """`$XDG_STATE_HOME`, else `~/.local/state` (the XDG default) — base for saw's cross-run state
    (the autorun baseline). State, not cache: losing it degrades gracefully but it is meant
    to persist longitudinally on a workstation."""
    return get(XDG_STATE_HOME) or os.path.join(os.path.expanduser("~"), ".local", "state")


def autorun_baseline_path() -> str | None:
    """Explicit override for the autorun baseline file (`SAW_AUTORUN_BASELINE`), else None → the
    caller composes the default under `xdg_state_home()`."""
    return get(SAW_AUTORUN_BASELINE)
