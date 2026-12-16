"""The refusals the rebuild adds to the environment of a git call run outside any repository."""

VARIABLES_A_CALLER_MAY_SET = {"LC_ALL"}


def _environment_refusal(case: dict, inherited: dict) -> str:
    """Return why the rebuild refuses an operator-config case's environment, or an empty string."""
    callers, named = case["env"] or {}, case["named"] or {}
    changed = sorted(name for name, value in callers.items() if inherited.get(name) != value)
    refused = [name for name in changed + sorted(named) if name not in VARIABLES_A_CALLER_MAY_SET]
    if refused:
        return f"runs outside any repository, so {refused[0]} may not be set"
    dropped = sorted(name for name in inherited if name not in callers) if case["env"] is not None else []
    return f"runs outside any repository, so {dropped[0]} may not be dropped" if dropped else ""


def refused_outside_a_repository(case: dict, inherited: dict) -> str | None:
    """Return the rebuild's refusal of a registered operator-config call's environment, or None."""
    if case["context"] != "OPERATOR_CONFIG" or case["repo"] is not None:
        return None
    why = _environment_refusal(case, inherited)
    return f"saw refused to run git {' '.join(case['args'][:3])} as {case['context']}: {why}" if why else None
