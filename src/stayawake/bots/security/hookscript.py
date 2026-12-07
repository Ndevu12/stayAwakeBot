#!/usr/bin/env python3
"""The git hook scripts saw installs: where they live, how they read, and how to tell one apart."""
from __future__ import annotations

import datetime
import json
import os
import re
import shlex
import sys
import sysconfig
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import Callable

from stayawake.bots.security import records
from stayawake.utils import atomicwrite, env, pathsafe
from stayawake.lib import git as gitutil
from stayawake.lib.git import runs_directly
from stayawake.lib.git.exec_surface import HOOK_NAMES  # noqa: F401  (re-export)
from stayawake.utils import onpath, own_command


MARKER = "stayawake-scan-on-clone"
HOOKS = ("post-checkout", "post-merge", "post-rewrite", "pre-push")
LOCATION = "git-hook"


def template_dir() -> Path:
    """Return saw's managed git template directory."""
    return hooks_dir().parent


def hooks_dir() -> Path:
    """Return the hooks directory inside saw's template directory, named in the table the git
    stand-in reads too."""
    return Path(env.xdg_config_home()).joinpath(*runs_directly.tables()["saws_own_hooks_folder"])


def history_checked_path() -> Path:
    """Return the file of the commit, by repository, whose merges saw's hooks last found clean."""
    return records.path("hook-history-checked.json")


def settings_scan_path() -> Path:
    """Return the file of clean scans saw's hook in git's settings made, by repository."""
    return records.path("hook-settings-scans.json")


def warnings_shown_path() -> Path:
    """Return the file of the infected warnings saw's hooks showed, by repository and git operation."""
    return records.path("hook-warnings-shown.json")


def checks_made_path() -> Path:
    """Return the file of the checks saw's hooks completed, by repository and git operation, with their
    outcomes."""
    return records.path("hook-checks-made.json")


def cache_path() -> Path:
    """Return the per-repository last-scanned-SHA cache file."""
    return records.path("hook-scan-cache.json")


def clean_contents_dir() -> Path:
    """Return the folder of the contents saw's hook scanned clean in each working tree."""
    return records.path("hook-clean-contents")


def declaration_path() -> Path:
    """Return the file where `saw hook install` records what it installed."""
    return Path(env.xdg_config_home()) / "saw" / "hook-install.json"


def runs(program: str) -> bool:
    """Return whether `program` is a file this account can run. Takes its path."""
    return os.path.isfile(program) and os.access(program, os.X_OK)


def saw_executable() -> str | None:
    """Return the path of a `saw` program that runs, or None when there is none."""
    beside_python = os.path.join(sysconfig.get_path("scripts") or "", "saw.exe" if os.name == "nt" else "saw")
    started_from = own_command.started_from()
    started_as = os.path.realpath(started_from) if started_from else ""
    for program in (onpath.program_on_path("saw") or "", beside_python, started_as):
        if program and runs(program):
            return program
    return None


def declare(saw: str, config: str | None, hooks: Path | None = None,
            hooks_folders: list[Path] | None = None) -> bool:
    """Record the `saw`, operator config, template hooks directory and every folder git runs every
    repository's hooks from that saw installed into. Takes them; `hooks` defaults to saw's own
    directory. Returns True when the record reads back."""
    path = declaration_path()
    where = str(hooks or hooks_dir())
    folders = [str(f) for f in hooks_folders or []]
    record = {"saw": saw, "config": config, "hooks": where}
    if folders:
        record["hooks_folders"] = folders
    given = [str(f) for f in hooks_written()]
    if given:
        record["hooks_written"] = given
    try:
        if not atomicwrite.replace(path, json.dumps(record), mode=atomicwrite.AS_A_PLAIN_WRITE):
            return False
        return (installed() == (saw, config) and installed_into() == Path(where)
                and [str(f) for f in installed_hooks_folders()] == folders)
    except OSError:
        return False


def _record() -> dict | None:
    try:
        path = declaration_path()
        if path.is_symlink():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("saw"), str) or not os.path.isabs(data["saw"]):
        return None
    return data


def installed() -> tuple[str, str | None] | None:
    """Return the (`saw`, config) recorded by the last install, or None when nothing is recorded."""
    data = _record()
    if data is None:
        return None
    config = data.get("config")
    return (data["saw"], config if isinstance(config, str) and os.path.isabs(config) else None)


def installed_into() -> Path | None:
    """Return the hooks directory the last install wrote into, or None when nothing is recorded."""
    data = _record()
    where = data.get("hooks") if data else None
    return Path(where) if isinstance(where, str) and os.path.isabs(where) else (hooks_dir() if data else None)


def installed_hooks_folders() -> list[Path]:
    """Return every folder git runs every repository's hooks from that saw installed into."""
    data = _record()
    held = data.get("hooks_folders") if data else None
    return [Path(f) for f in held if isinstance(f, str) and os.path.isabs(f)] if isinstance(held, list) else []


def hooks_written() -> list[Path]:
    """Return every hooks directory of the person's, in a repository or a template folder, that
    `saw hook install` wrote saw's hooks into."""
    data = _record()
    held = data.get("hooks_written") if data else None
    return [Path(f) for f in held if isinstance(f, str) and os.path.isabs(f)] if isinstance(held, list) else []


def remember_hooks_written(folders: list[Path]) -> bool:
    """Add hooks directories saw's hooks were written into to the record of what was installed.
    Takes them. Returns True when the record reads back with them."""
    if not folders:
        return True
    data = _record()
    if data is None:
        return False
    held = [str(f) for f in hooks_written()]
    held += [str(f) for f in folders if str(f) not in held]
    data["hooks_written"] = held
    try:
        if not atomicwrite.replace(declaration_path(), json.dumps(data), mode=atomicwrite.AS_A_PLAIN_WRITE):
            return False
    except OSError:
        return False
    return [str(f) for f in hooks_written()] == held


def forget() -> None:
    """Remove the record of what was installed and the list of seeded repositories."""
    try:
        declaration_path().unlink()
    except OSError:
        pass
    records.remove(cache_path())


def global_template_dir() -> str | None:
    """Return git's global `init.templateDir`, read with the files it includes, or None when unset."""
    val = gitutil.stdout(None, ["config", "--global", "--includes", "--get", "init.templateDir"],
                         context=gitutil.OPERATOR_CONFIG).strip()
    return os.path.expanduser(val) if val else None


def settings_hook(event: str) -> str:
    """Name the hook saw sets in git's settings for an event. Takes the event. Returns the name."""
    return f"saw-{event}"


def settings_command(event: str, saw: str, config: str | None) -> str:
    """Write the command saw's hook in git's settings runs for an event. Takes the event, the `saw`
    executable and the operator config. Returns the command line."""
    cfg = f" --config {shlex.quote(config)}" if config else ""
    quoted = shlex.quote(saw)
    return f'[ ! -f {quoted} ] || [ ! -x {quoted} ] || {quoted} hook run{cfg} --from-settings {event} "$@" || true; :'


def _parts(event: str, saw: str, config: str | None) -> tuple[str, str, str]:
    """Return the header, the line naming the person's own hook, and the saw command of the script
    for `event`."""
    cfg = f" --config {shlex.quote(config)}" if config else ""
    head = ("#!/bin/sh\n"
            f"# {MARKER} ({event}) — installed by `saw hook install` (#1195). Must never fail git.\n")
    return head, f'_local="$(dirname "$0")/{event}.local"\n', f'{shlex.quote(saw)} hook run{cfg} {event}'


_INPUT_GUARD = '[ -e /dev/fd/0 ] || [ ! -d /dev/fd ] || exec </dev/null\n'


def _read_input(name: str) -> str:
    """Return the script lines that read a hook's input into the shell variable `name`, and never wait
    when git gave the hook no input. Takes the variable's name. Returns the lines."""
    return _INPUT_GUARD + f'{name}="$(cat)"\n'


def _read_input_as_earlier(name: str) -> str:
    """Return the line an earlier saw used to read a hook's input into the shell variable `name`. Takes
    the variable's name. Returns the line."""
    return f'{name}="$(cat)"\n'


_SET_PATH_TO_ITS_ABSOLUTE_FOLDERS = (
    '_saw_given_path="$PATH"; _saw_path=; _saw_ifs="$IFS"\n'
    'set -f; IFS=:\n'
    'for _saw_dir in $PATH; do case "$_saw_dir" in /*) _saw_path="${_saw_path:+$_saw_path:}$_saw_dir";; esac; done\n'
    'IFS="$_saw_ifs"; set +f\n'
    'PATH="${_saw_path:-/usr/bin:/bin}"; export PATH\n')
_RUN_OWN_HOOK_WITH_THE_GIVEN_PATH = 'PATH="$_saw_given_path" "$_local" "$@"'
_RUN_OWN_HOOK_AS_EARLIER = '"$_local" "$@"'
_AS_EARLIER = {"set_path": "", "run_own_hook": _RUN_OWN_HOOK_AS_EARLIER}
_LFS_MISSING = ("This repository uses Git LFS, but git-lfs was not found on your path. Install Git LFS, "
                "then push again.")
_LFS_MISSING_WITHOUT_INSTALL_ADVICE = "This repository uses Git LFS, but git-lfs was not found on your path."


def _chain_text(lfs_missing: str, run_own_hook: str) -> str:
    return ('_feed() { [ -z "$_refs" ] || printf \'%s\\n\' "$_refs"; }\n'
            '_chain() {\n'
            f'if [ -x "$_local" ]; then {run_own_hook}; return $?; fi\n'
            'git config --local --get lfs.repositoryformatversion >/dev/null 2>&1 || { cat >/dev/null; return 0; }\n'
            f'command -v git-lfs >/dev/null 2>&1 || {{ echo "{lfs_missing}" >&2; return 2; }}\n'
            'git lfs pre-push "$@"\n'
            '}\n')


_FEED_PAIRS = '_feed() { [ -z "$_pairs" ] || printf \'%s\\n\' "$_pairs"; }\n'


def _inbound_script(head: str, local: str, run_saw: str, set_path: str = _SET_PATH_TO_ITS_ABSOLUTE_FOLDERS,
                    run_own_hook: str = _RUN_OWN_HOOK_WITH_THE_GIVEN_PATH) -> str:
    return (head
            + set_path
            + f'{run_saw} "$@" </dev/null || true\n'
            + local
            + f'[ -x "$_local" ] && {run_own_hook} || true\n'
            + "exit 0\n")


def _rewrite_script(head: str, local: str, run_saw: str, read: Callable[[str], str] = _read_input,
                    set_path: str = _SET_PATH_TO_ITS_ABSOLUTE_FOLDERS,
                    run_own_hook: str = _RUN_OWN_HOOK_WITH_THE_GIVEN_PATH) -> str:
    return (head
            + set_path
            + local
            + _FEED_PAIRS
            + read("_pairs")
            + f'_feed | {run_saw} "$@" || true\n'
            + f'if [ -x "$_local" ]; then _feed | {run_own_hook}; fi\n'
            + "exit 0\n")


def _push_script(head: str, local: str, run_saw: str, lfs_missing: str = _LFS_MISSING,
                 read: Callable[[str], str] = _read_input, set_path: str = _SET_PATH_TO_ITS_ABSOLUTE_FOLDERS,
                 run_own_hook: str = _RUN_OWN_HOOK_WITH_THE_GIVEN_PATH) -> str:
    return (head
            + set_path
            + local
            + _chain_text(lfs_missing, run_own_hook)
            + read("_refs")
            + f'_feed | {run_saw} "$@" || true\n'
            + '_feed | _chain "$@"\n'
            + 'exit $?\n')


_SCRIPTS_NEWEST_FIRST: dict[str, tuple[Callable[[str, str, str], str], ...]] = {
    "post-checkout": (_inbound_script,
                      partial(_inbound_script, **_AS_EARLIER)),
    "post-merge": (_inbound_script,
                   partial(_inbound_script, **_AS_EARLIER)),
    "post-rewrite": (_rewrite_script,
                     partial(_rewrite_script, **_AS_EARLIER),
                     partial(_rewrite_script, read=_read_input_as_earlier, **_AS_EARLIER),
                     partial(_inbound_script, **_AS_EARLIER)),
    "pre-push": (_push_script,
                 partial(_push_script, **_AS_EARLIER),
                 partial(_push_script, read=_read_input_as_earlier, **_AS_EARLIER),
                 partial(_push_script, lfs_missing=_LFS_MISSING_WITHOUT_INSTALL_ADVICE, read=_read_input_as_earlier,
                         **_AS_EARLIER)),
}


def render(event: str, saw: str, config: str | None) -> str:
    """Return the hook script saw installs for `event`, calling the `saw` executable."""
    return _SCRIPTS_NEWEST_FIRST[event][0](*_parts(event, saw, config))


def render_earlier(event: str, saw: str, config: str | None) -> list[str]:
    """Return every hook script an earlier saw installed for `event`, newest first, calling the `saw`
    executable."""
    return [write(*_parts(event, saw, config)) for write in _SCRIPTS_NEWEST_FIRST[event][1:]]


_QUOTED = r"(?:[\w@%+=:,./-]{1,1024}|'(?:[^'\n]|'\"'\"'){0,1024}')"
_SAW_CMD = rf"(?P<command>(?P<saw>{_QUOTED}) hook run(?P<cfg>(?: --config {_QUOTED})?) (?P=event))"
_EVENT_SLOT = "SAWEVENTSLOT"
_SAW_SLOT = "SAWPROGRAMSLOT"


def _template(write: Callable[[str, str, str], str], event: str) -> re.Pattern:
    """Compile the pattern of the script `write` produces for `event`, with any saw and config. Takes the
    script's writer and the event. Returns the pattern."""
    text = re.escape(write(*_parts(_EVENT_SLOT, _SAW_SLOT, None)))
    text = text.replace(re.escape(f"{_SAW_SLOT} hook run {_EVENT_SLOT}"), _SAW_CMD, 1)
    text = text.replace(_EVENT_SLOT, f"(?P<event>{re.escape(event)})", 1)
    return re.compile(text.replace(_EVENT_SLOT, "(?P=event)"))


_TEMPLATES = {event: tuple(_template(write, event) for write in writes)
              for event, writes in _SCRIPTS_NEWEST_FIRST.items()}


def _pristine_match(text: str):
    """Return the match for a hook script saw installs or an earlier saw installed, from whichever
    template fits, or None."""
    return next((m for templates in _TEMPLATES.values() for m in (t.fullmatch(text) for t in templates) if m),
                None)

def is_ours(path: Path) -> bool:
    """Return True if the file at `path` carries saw's hook marker."""
    try:
        return pathsafe.is_regular_file(path) and claims_ours(path.read_text(errors="replace"))
    except OSError:
        return False


_HEADER = re.compile(rf"^# {re.escape(MARKER)} \((?:{'|'.join(map(re.escape, HOOKS))})\)", re.MULTILINE)


def claims_ours(text: str) -> bool:
    """Return True if `text` carries the header line of a hook saw installs."""
    return _HEADER.search(text) is not None


def is_pristine(text: str) -> bool:
    """Return True if `text` is exactly a hook script saw installs, unmodified."""
    return _pristine_match(text) is not None


def event_of(text: str) -> str | None:
    """Return the event an unmodified hook script serves, or None."""
    m = _pristine_match(text)
    return m.group("event") if m else None


def is_installed(text: str, expected: tuple[str, str | None] | None = None) -> bool:
    """Return True if `text` is exactly the hook saw installs for its event with the recorded
    `saw` and config (`expected`, else what was declared, else the saw running now)."""
    event = event_of(text)
    if event is None:
        return False
    saw, config = expected or installed() or (saw_executable() or "saw", None)
    return text == render(event, saw, config)


def _is_previous(text: str, expected: tuple[str, str | None] | None = None) -> bool:
    """Return True if `text` is exactly the hook an earlier saw installed for its event with the
    recorded `saw` and config."""
    event = event_of(text)
    if event is None:
        return False
    saw, config = expected or installed() or (saw_executable() or "saw", None)
    return text in render_earlier(event, saw, config)


def saw_command(text: str) -> list[str] | None:
    """Return the `saw` command an unmodified hook script runs, as argv, or None."""
    m = _pristine_match(text)
    if m is None:
        return None
    try:
        return shlex.split(m.group("command"))
    except ValueError:
        return None


def seeded_repositories() -> list[Path]:
    """Return the repositories saw's hooks have scanned, from the hook cache."""
    try:
        cache = json.loads(records.read_text(cache_path()))
    except (OSError, ValueError):
        return []
    if not isinstance(cache, dict):
        return []
    return [Path(root) for root in sorted(cache)
            if isinstance(root, str) and os.path.isabs(root) and os.path.isdir(root)
            and os.path.lexists(os.path.join(root, ".git"))]


def hook_folders(unread: list | None = None) -> list[tuple[Path, Path | None]]:
    """List every distinct hooks directory git runs on this account through a template saw manages or
    an operator configured: the template directories and each seeded repository's. Takes a list
    each seeded repository git cannot answer for is appended to. Returns each directory once, with the
    repository it runs hooks for, or None for a template or a folder git runs every repository's
    hooks from."""
    folders: list[tuple[Path, Path | None]] = [(hooks_dir(), None)]
    configured = global_template_dir()
    candidates: list[tuple[Path, Path | None]] = (
        [(Path(os.path.expanduser(configured)) / "hooks", None)] if configured else [])
    candidates += [(folder, None) for folder in installed_hooks_folders()]
    for repo in seeded_repositories():
        found = repository_hooks_dir(repo)
        if found is not None:
            candidates.append((found, repo))
        elif unread is not None:
            unread.append(repo)
    for candidate, repo in candidates:
        if not any(_same(candidate, d) for d, _ in folders):
            folders.append((candidate, repo))
    return folders


def hook_dirs(unread: list | None = None) -> list[Path]:
    """Return every distinct hooks directory git runs on this account through a template saw manages
    or an operator configured: the template directories and each seeded repository's.
    A seeded repository git cannot answer for is appended to `unread`."""
    return [folder for folder, _ in hook_folders(unread)]


def repository_redirects_hooks(repo: Path) -> bool:
    """Return True if `repo` sets `core.hooksPath`, even to nothing, so git runs its hooks from
    somewhere other than the directory saw's template seeded."""
    env_ = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")}
    res = gitutil.run(repo, ["config", "--get", "core.hooksPath"], env=env_)
    return res is not None and res.returncode == 0


def repository_hooks_dir(repo: Path) -> Path | None:
    """Return the directory git runs hooks from for `repo`, or None when git cannot say."""
    answer = _ask(repo, ["rev-parse", "--git-path", "hooks"]).strip()
    if not answer:
        return None
    path = Path(os.path.expanduser(answer))
    return path if path.is_absolute() else Path(os.path.normpath(repo / path))


def repository_own_hooks_dir(repo: Path) -> Path | None:
    """Return the hooks directory inside `repo`'s own git directory, whatever `core.hooksPath` says, or
    None when git cannot say."""
    answer = _ask(repo, ["rev-parse", "--git-common-dir"]).strip()
    if not answer:
        return None
    path = Path(os.path.expanduser(answer))
    return (path if path.is_absolute() else Path(os.path.normpath(repo / path))) / "hooks"


def inside_a_git_directory(path: Path) -> bool:
    """Tell whether git counts `path` as inside a repository's git directory. Takes the path. Returns
    False when git cannot say."""
    return _ask(path, ["rev-parse", "--is-inside-git-dir"]).strip() == "true"


def _ask(repo: Path, args: list[str]) -> str:
    """Return git's stdout for `args` in `repo`, with no environment steering it elsewhere."""
    env_ = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")}
    res = gitutil.run(repo, args, env=env_)
    return res.stdout if res is not None and res.returncode == 0 else ""


def in_managed_dir(path: Path) -> bool:
    """Return True if `path` sits directly in the hooks directory saw manages for itself alone."""
    return _same(path.parent, hooks_dir())


PRISTINE = "pristine"
STALE = "stale"
OUTDATED = "outdated"
ALTERED = "altered"
FOREIGN = "foreign"
ABSENT = "absent"


def verdict(path: Path, expected: tuple[str, str | None] | None = None) -> str:
    """Return what the file at `path` is to saw: `PRISTINE` (exactly the hook saw installs with
    the recorded `saw` and config, and runnable), `STALE` (shaped like one but naming another
    saw or config, or not runnable), `ALTERED` (claims to be one but is not), `FOREIGN` (not
    saw's) or `ABSENT`. A hook saw installs for another event than the one `path` is named for is
    `ALTERED`."""
    try:
        if path.is_symlink() or not path.is_file():
            return ABSENT if not path.is_symlink() and not path.exists() else FOREIGN
        text = path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return FOREIGN
    if is_pristine(text):
        if event_of(text) != path.name:
            return ALTERED
        if not os.access(path, os.X_OK):
            return STALE
        if is_installed(text, expected):
            return PRISTINE
        return OUTDATED if _is_previous(text, expected) else STALE
    return ALTERED if claims_ours(text) else FOREIGN


def set_aside_dir() -> Path:
    """Return the directory saw keeps what it removed from a hooks directory."""
    return Path(env.xdg_state_home()) / "saw" / "set-aside" / "hooks"


def set_aside(path: Path) -> Path | None:
    """Move `path`, a file or directory, whole into a fresh folder under `set_aside_dir()` beside a
    record of where it came from; return that folder, or None if it could not be moved."""
    try:
        stat = path.lstat()
        digest = digest_file(path) if path.is_file() and not path.is_symlink() else None
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
        root = set_aside_dir()
        if root.is_symlink():
            return None
        folder = atomicwrite.new_folder(root, f"{stamp}-{_plain_name(path.name)}")
        record = {"path": str(path), "sha256": digest, "size": stat.st_size,
                  "mode": oct(stat.st_mode), "mtime": stat.st_mtime, "when": stamp,
                  "symlink_target": os.readlink(path) if path.is_symlink() else None}
        if not atomicwrite.replace(folder / "origin.json", json.dumps(record, indent=2),
                                   mode=atomicwrite.AS_A_PLAIN_WRITE, at_a_link=atomicwrite.FOLLOW_A_TRUSTED_LINK):
            return None
        atomicwrite.new_folder(folder, "kept", tries=1)
        atomicwrite.move_into(path, folder / "kept", path.name)
        moved = os.path.lexists(folder / "kept" / path.name) and not os.path.lexists(path)
        return folder if moved else None
    except (OSError, ValueError):
        return None


def _plain_name(name: str) -> str:
    """Return `name` reduced to letters, digits, dot, dash and underscore, at most 64 long."""
    kept = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
    return (kept or "file")[:64]


def recorded_saw_runs() -> bool:
    """Return False when the `saw` recorded at install is gone or cannot be executed."""
    recorded = installed()
    return recorded is None or runs(recorded[0])


def runs_as_git_runs_it(program: str, runs_in: Path | None) -> bool | None:
    """Tell whether a program a hook names runs when git runs the hook: a bare name is found through
    PATH, a relative path is taken from the repository the hook runs in. Takes the program the hook
    names and that repository, or None. Returns the answer, or None for a relative path with no
    repository to take it from."""
    if os.path.isabs(program):
        return runs(program)
    if not any(sep and sep in program for sep in (os.sep, os.altsep)):
        return onpath.program_on_path(program) is not None
    return runs(os.path.join(runs_in, program)) if runs_in is not None else None


def copies_that_cannot_run(hooks: Path, runs_in: Path | None = None) -> list[tuple[Path, str]]:
    """List the hooks saw installs in the folder `hooks` whose `saw` does not run when git runs them.
    Takes the folder and the repository its hooks run in, or None. Returns each file with the `saw` it
    names."""
    found: list[tuple[Path, str]] = []
    for event in HOOKS:
        path = hooks / event
        try:
            raw = None if path.is_symlink() else pathsafe.read_regular_bytes(path)
        except OSError:
            continue
        command = saw_command(raw.decode("utf-8", "replace")) if raw is not None else None
        if command and runs_as_git_runs_it(command[0], runs_in) is False:
            found.append((path, command[0]))
    return found


def altered_hooks(unread: list | None = None, dirs: list[Path] | None = None) -> list[Path]:
    """Return every file git runs on this account that saw should have installed and did not, or
    that sits in the directory saw manages for itself alone: altered saw hooks in every hooks
    directory, anything but a pristine saw hook in saw's own, and a saw hook that is gone from
    saw's own directory or from a repository saw seeded. Takes a list each folder or repository that
    cannot be read is appended to, and the hooks directories to look in, by default `hook_dirs()`.
    Returns those files."""
    found: list[Path] = []
    recorded = installed()
    expected = recorded or (saw_executable() or "saw", None)
    for d in hook_dirs(unread) if dirs is None else dirs:
        if not d.is_dir():
            continue
        try:
            children = sorted(d.iterdir())
        except OSError:
            if unread is not None:
                unread.append(d)
            continue
        own = _same(d, hooks_dir())
        if own and recorded:
            found += [d / e for e in HOOKS if not os.path.lexists(d / e)]
        for p in children:
            state = verdict(p, expected)
            if state == ALTERED or (own and state not in (PRISTINE, STALE, OUTDATED)) or (own and state == STALE and recorded):
                found.append(p)
    if recorded:
        for repo in seeded_repositories():
            d = repository_hooks_dir(repo)
            if d is None or repository_redirects_hooks(repo) or any(_same(d, t) for t in dirs_seen(d)):
                continue
            found += [d / e for e in HOOKS if not os.path.lexists(d / e)]
    return found


def dirs_seen(d: Path) -> list[Path]:
    """Return the template directories a repository's hooks directory must not be counted as."""
    configured = global_template_dir()
    return [hooks_dir()] + ([Path(configured) / "hooks"] if configured else [])


def runs_as_hook(name: str) -> bool:
    """Return True if git, or a hook saw installed, runs a file of this name."""
    return name in HOOK_NAMES or (name.endswith(".local") and name[:-len(".local")] in HOOKS)


MAX_SUPPORT_FILE = 1 << 20
MAX_SUPPORT_TOTAL = 16 << 20
MAX_SUPPORT_FILES = 4096
MAX_DIGEST_FILE = 64 << 20
MAX_DIGEST_TOTAL = 256 << 20
HEAD_BYTES = 1024
_SHELL_SUFFIXES = frozenset({".sh", ".bash", ".zsh", ".ksh", ".dash"})
_PROGRAM_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".rb", ".pl", ".php", ".lua",
                               ".tcl", ".awk", ".ps1"})


def read_head(path: Path, limit: int = HEAD_BYTES) -> bytes | None:
    """Return the first `limit` bytes of a regular file, or None if it cannot be read."""
    try:
        if not pathsafe.is_regular_file(path):
            return None
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return None


def digest_file(path: Path, limit: int | None = None) -> str | None:
    """Return `sha256:size` over the whole of a regular file of at most `limit` bytes (default
    `MAX_DIGEST_FILE`), else None."""
    limit = MAX_DIGEST_FILE if limit is None else limit
    try:
        if not pathsafe.is_regular_file(path) or path.stat().st_size > limit:
            return None
        h = sha256()
        size = 0
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                size += len(chunk)
        return f"{h.hexdigest()}:{size}"
    except OSError:
        return None


def honours_exec_bit(hooks: Path) -> bool:
    """Return False when git records that the filesystem holding `hooks` cannot keep an executable bit."""
    answer = gitutil.stdout(hooks, ["config", "--type=bool", "--get", "core.fileMode"])
    return answer.strip().lower() != "false"


def support_kind(path: Path, exec_bit_meaningful: bool, shebang_is_shell: Callable[[str], bool]) -> str:
    """Return "binary", "shell", "program" or "notes" for a support file, from its head, name and
    mode; `shebang_is_shell` judges a `#!` line."""
    head = read_head(path)
    if head is None or b"\x00" in head:
        return "binary"
    if head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"#!"):
        return "shell" if shebang_is_shell(head.decode("utf-8", "replace")) else "program"
    suffix = path.suffix.lower()
    if suffix in _SHELL_SUFFIXES:
        return "shell"
    if suffix in _PROGRAM_SUFFIXES:
        return "program"
    if not suffix and exec_bit_meaningful and os.access(path, os.X_OK):
        return "shell"
    return "notes"


def is_entry(hooks: Path, path: Path) -> bool:
    """Return True if `path` is a hook git runs from `hooks`: a runnable name, executable, at the root."""
    return path.parent == hooks and runs_as_hook(path.name) and os.access(path, os.X_OK)


def support_files(hooks: Path, unread: list) -> list[Path]:
    """Return every file under `hooks` that is not a hook git runs, shallowest first, up to one past
    `MAX_SUPPORT_FILES`, appending every directory that could not be listed to `unread`."""
    found: list[Path] = []
    pending = [hooks]
    while pending and len(found) <= MAX_SUPPORT_FILES:
        d = pending.pop(0)
        try:
            children = sorted(d.iterdir())
        except OSError:
            unread.append(d)
            continue
        for p in children:
            if p.is_dir():
                pending.append(p)
            elif p.is_file() and not is_entry(hooks, p):
                found.append(p)
    return found


def _same(a: Path, b: Path) -> bool:
    try:
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
        return os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return str(a) == str(b)
