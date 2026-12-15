"""The refusals the rebuild adds to an operator-config command main runs."""
from stayawake.lib.git import allowlist

VARIABLES_A_CALLER_MAY_SET = {"LC_ALL"}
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


def _refusal(case: dict, inherited: dict) -> str:
    """Return why the rebuild refuses an operator-config case main runs, or an empty string."""
    callers, named = case["env"] or {}, case["named"] or {}
    changed = sorted(name for name, value in callers.items() if inherited.get(name) != value)
    refused = [name for name in changed + sorted(named) if name not in VARIABLES_A_CALLER_MAY_SET]
    if refused:
        return f"runs outside any repository, so {refused[0]} may not be set"
    dropped = sorted(name for name in inherited if name not in callers) if case["env"] is not None else []
    if dropped:
        return f"runs outside any repository, so {dropped[0]} may not be dropped"
    global_options, sub, rest = allowlist.split(list(case["args"]))
    setting = next((option for option in global_options if option == "-c" or option.split("=")[0] == "--config-env"), None)
    if setting:
        return f"runs outside any repository, so `{setting.split('=')[0]}` may not be given"
    return _config_read_refusal(rest) if sub == "config" else ""


def refused_in_the_rebuild(case: dict, inherited: dict) -> str | None:
    """Return the rebuild's refusal of a chokepoint case main runs, or None."""
    if case["context"] != "OPERATOR_CONFIG" or case["repo"] is not None:
        return None
    why = _refusal(case, inherited)
    return f"saw refused to run git {' '.join(case['args'][:3])} as OPERATOR_CONFIG: {why}" if why else None
