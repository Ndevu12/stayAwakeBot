"""The rebuild refuses an operator-config read whose caller locates a repository or a settings file, where main runs it."""
from stayawake.lib.git import contexts

LOCATIONS = contexts.GIT_LOCATION_VARS | {"GIT_DISCOVERY_ACROSS_FILESYSTEM"}
SETTINGS_FILES = set(contexts._ISOLATION_VARS)


def refused_in_the_rebuild(case: dict, inherited: dict) -> str | None:
    """Return the rebuild's refusal of a chokepoint case main runs, or None."""
    if case["context"] != "OPERATOR_CONFIG" or case["repo"] is not None:
        return None
    callers, named = case["env"] or {}, case["named"] or {}
    changed = sorted(name for name, value in callers.items() if name in LOCATIONS | SETTINGS_FILES and inherited.get(name) != value)
    located = changed + sorted(name for name in named if name in LOCATIONS)
    if not located:
        return None
    shown = " ".join(case["args"][:3])
    return f"saw refused to run git {shown} as OPERATOR_CONFIG: runs outside any repository, so {located[0]} may not be set"
