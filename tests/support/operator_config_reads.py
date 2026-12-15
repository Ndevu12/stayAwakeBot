"""The refusals the rebuild adds to a git command main runs."""
from stayawake.lib.git import allowlist

VARIABLES_A_CALLER_MAY_SET = {"LC_ALL"}
GLOBAL_OPTIONS_WITH_VALUE = {"-c"}
GLOBAL_OPTIONS_JOINED = ("--git-dir=",)
SETTINGS_A_CALLER_MAY_GIVE = {"core.commitgraph"}
CONFIG_READS = {"--get", "--get-all", "--get-regexp", "--list", "-l"}
CONFIG_READ_OPTIONS = {"-z", "--null", "--show-origin", "--show-scope", "--includes", "--global", "--system", "--type=bool"}


def _config_read_refusal(rest: list[str]) -> str:
    """Return why the rebuild refuses a `git config` that is not one read, or an empty string."""
    reads, names, listing = 0, 0, False
    for arg in rest:
        if arg in CONFIG_READS:
            reads, listing = reads + 1, arg in ("--list", "-l")
        elif not arg.startswith("-"):
            names += 1
        elif arg not in CONFIG_READ_OPTIONS:
            return f"`git config {arg}` is not a read"
    return "`git config` other than one read" if reads != 1 or names != (0 if listing else 1) else ""


def _unlisted_option(global_options: list[str]) -> str | None:
    """Return the first global option the rebuild does not take, or None."""
    i = 0
    while i < len(global_options):
        option = global_options[i]
        if option in GLOBAL_OPTIONS_WITH_VALUE:
            i += 2
        elif option.startswith(GLOBAL_OPTIONS_JOINED):
            i += 1
        else:
            return option.split("=")[0]
    return None


def _folded_key(key: str) -> str:
    """Return a setting's name with its section and variable in lower case."""
    first, last = key.find("."), key.rfind(".")
    return key[:first].lower() + key[first:last] + key[last:].lower() if 0 <= first < last else key.lower()


def _refused_setting(global_options: list[str]) -> str | None:
    """Return the first setting given with `-c` that the rebuild does not take, or None."""
    i = 0
    while i < len(global_options):
        if global_options[i] == "-c" and i + 1 < len(global_options):
            if (key := _folded_key(global_options[i + 1].split("=")[0])) not in SETTINGS_A_CALLER_MAY_GIVE:
                return key
            i += 2
            continue
        i += 1
    return None


def _environment_refusal(case: dict, inherited: dict) -> str:
    """Return why the rebuild refuses an operator-config case's environment, or an empty string."""
    callers, named = case["env"] or {}, case["named"] or {}
    changed = sorted(name for name, value in callers.items() if inherited.get(name) != value)
    refused = [name for name in changed + sorted(named) if name not in VARIABLES_A_CALLER_MAY_SET]
    if refused:
        return f"runs outside any repository, so {refused[0]} may not be set"
    dropped = sorted(name for name in inherited if name not in callers) if case["env"] is not None else []
    return f"runs outside any repository, so {dropped[0]} may not be dropped" if dropped else ""


def _refusal(case: dict, inherited: dict) -> str:
    """Return why the rebuild refuses a case main runs, or an empty string."""
    context, repo = case["context"], case["repo"]
    if repo is not None and (context == "OPERATOR_CONFIG" or (context in ("SAW_OWNED", "OPERATOR_PUSH") and not case["owned"])):
        return ""
    if context == "OPERATOR_CONFIG" and (why := _environment_refusal(case, inherited)):
        return why
    global_options, sub, rest = allowlist.split(list(case["args"]))
    if unlisted := _unlisted_option(global_options):
        return f"`{unlisted}` is not a git option saw gives"
    if context == "OPERATOR_CONFIG" and "-c" in global_options:
        return "runs outside any repository, so `-c` may not be given"
    if refused := _refused_setting(global_options):
        return f"a caller may not set `{refused}`"
    return _config_read_refusal(rest) if context == "OPERATOR_CONFIG" and sub == "config" else ""


def refused_in_the_rebuild(case: dict, inherited: dict) -> str | None:
    """Return the rebuild's refusal of a chokepoint case main runs, or None."""
    why = _refusal(case, inherited)
    return f"saw refused to run git {' '.join(case['args'][:3])} as {case['context']}: {why}" if why else None
