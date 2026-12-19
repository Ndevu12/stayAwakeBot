"""Builds a row's git repository from its steps, in order: each step is a mapping with one action, an
optional `in: origin` (default: the folder) and an optional `message`."""
# - commit: {files}        write the files, stage everything, commit (an empty mapping commits as is)
# - edit: {files}          write the files and leave them uncommitted
# - stage: {files}         write the files and stage them
# - remove: [paths]        delete the paths from the working tree
# - branch: name           create the branch and switch to it
# - switch: name           switch to the branch
# - clone: true            make the folder a clone of the origin (before any other folder step)
# - fetch: true            fetch from the origin into the folder
# - git: [args]            any other plain git command
#
# The origin is a bare repository at {origin}, filled from a checkout beside it that pushes every
# branch after each origin step. A folder repository made without `clone` starts on `main`.
from pathlib import Path

ACTIONS = frozenset({"commit", "edit", "stage", "remove", "branch", "switch", "clone", "fetch", "git"})
STEP_EXTRAS = frozenset({"in", "message"})
PLACES = frozenset({"folder", "origin"})
PUSHES = frozenset({"commit", "branch", "switch", "git"})


def build_repository(sandbox, steps: list) -> None:
    """Run a row's repository steps in the sandbox. Takes the sandbox and the steps."""
    started = set()
    for index, step in enumerate(steps):
        action = _action(step, index)
        place = step.get("in", "folder")
        if place not in PLACES:
            raise ValueError(f"repository step {index}: `in` is folder or origin, not {place!r}")
        if action == "clone":
            _clone(sandbox, started, index)
            continue
        checkout = sandbox.seed if place == "origin" else sandbox.folder
        if place not in started:
            _start(sandbox, place)
            started.add(place)
        _act(sandbox, checkout, action, step, index)
        if place == "origin" and action in PUSHES:
            sandbox.git(checkout, "push", "-q", "--all", "origin")


def _action(step, index: int) -> str:
    if not isinstance(step, dict):
        raise ValueError(f"repository step {index}: expected a mapping, found {step!r}")
    actions = sorted(set(step) & ACTIONS)
    unknown = sorted(set(step) - ACTIONS - STEP_EXTRAS)
    if len(actions) != 1 or unknown:
        raise ValueError(f"repository step {index}: one action among {sorted(ACTIONS)}; found {sorted(step)}")
    return actions[0]


def _start(sandbox, place: str) -> None:
    if place == "origin":
        sandbox.git(sandbox.root, "init", "-q", "--bare", "-b", "main", str(sandbox.origin))
        sandbox.git(sandbox.root, "init", "-q", "-b", "main", str(sandbox.seed))
        sandbox.git(sandbox.seed, "remote", "add", "origin", str(sandbox.origin))
    else:
        sandbox.git(sandbox.root, "init", "-q", "-b", "main", str(sandbox.folder))


def _clone(sandbox, started: set, index: int) -> None:
    if "origin" not in started or "folder" in started:
        raise ValueError(f"repository step {index}: clone comes after an origin step and before any folder step")
    sandbox.folder.rmdir()
    sandbox.git(sandbox.root, "clone", "-q", str(sandbox.origin), str(sandbox.folder))
    started.add("folder")


def _act(sandbox, checkout: Path, action: str, step: dict, index: int) -> None:
    value = step[action]
    if action in ("commit", "edit", "stage"):
        sandbox.write(checkout, value or {})
    if action == "commit":
        sandbox.git(checkout, "add", "-A")
        sandbox.git(checkout, "commit", "-q", "--allow-empty", "-m", step.get("message") or f"step {index}")
    elif action == "stage":
        sandbox.git(checkout, "add", "--", *[sandbox.path_name(name) for name in value])
    elif action == "remove":
        for name in value:
            (checkout / sandbox.path_name(name)).unlink()
    elif action == "branch":
        sandbox.git(checkout, "switch", "-q", "-c", str(value))
    elif action == "switch":
        sandbox.git(checkout, "switch", "-q", str(value))
    elif action == "fetch":
        sandbox.git(checkout, "fetch", "-q", "origin")
    elif action == "git":
        sandbox.git(checkout, *value)
